//! GSSAPI (MIT Kerberos) as a server. Every `unsafe` of the crate on Unix is in this file.
//!
//! The service's credentials are acquired once from the keytab (a credential store of its own,
//! never the process-wide `KRB5_KTNAME`), for the SPNEGO mechanism with its negotiable mechanisms
//! set to Kerberos unless `ntlm` is on.

use std::ffi::{CString, c_void};
use std::ptr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use coqui_access::error;
use coqui_access::guatiao::library::ProviderError;
use libgssapi_sys as gss;

use super::Opened;
use crate::config::NegotiateConfig;
use crate::engine::{Acceptor, Context, Established, Progress, Refused};
use crate::keytab;
use crate::ticket;

/// `GSS_C_CHANNEL_BOUND_FLAG` (MIT 1.19): the client's channel bindings were present and matched.
const CHANNEL_BOUND_FLAG: u32 = 2048;
/// The system keytab, when neither the configuration nor `KRB5_KTNAME` names one.
const SYSTEM_KEYTAB: &str = "/etc/krb5.keytab";

/// DER contents (without tag and length) of the mechanism OIDs.
const KRB5_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
/// Microsoft's Kerberos OID, 1.2.840.48018.1.2.2, which Windows clients offer first.
const KRB5_MS_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
const SPNEGO_OID: [u8; 6] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

fn oid(contents: &'static [u8]) -> gss::gss_OID_desc {
    gss::gss_OID_desc {
        length: contents.len() as u32,
        elements: contents.as_ptr().cast_mut().cast::<c_void>(),
    }
}

fn is_kerberos(mech: gss::gss_OID) -> bool {
    if mech.is_null() {
        return false;
    }
    // SAFETY: a mechanism OID GSSAPI returned names `length` bytes at `elements`.
    let bytes = unsafe {
        std::slice::from_raw_parts((*mech).elements.cast::<u8>(), (*mech).length as usize)
    };
    bytes == KRB5_OID || bytes == KRB5_MS_OID
}

/// The text of a buffer GSSAPI filled, released afterwards.
fn take_text(buffer: &mut gss::gss_buffer_desc) -> Option<String> {
    if buffer.value.is_null() {
        return None;
    }
    // SAFETY: GSSAPI filled `length` bytes at `value`.
    let text = String::from_utf8_lossy(unsafe {
        std::slice::from_raw_parts(buffer.value.cast::<u8>(), buffer.length)
    })
    .into_owned();
    let mut minor = 0;
    // SAFETY: the buffer was allocated by GSSAPI and is released once.
    unsafe {
        gss::gss_release_buffer(&mut minor, buffer);
    }
    Some(text)
}

/// A name GSSAPI returned, as text; releases it.
fn name_text(name: &mut gss::gss_name_t) -> Option<String> {
    if name.is_null() {
        return None;
    }
    let mut minor = 0;
    let mut buffer = gss::gss_buffer_desc {
        length: 0,
        value: ptr::null_mut(),
    };
    // SAFETY: `name` is a live name; the buffer is filled and then released by `take_text`.
    let major = unsafe { gss::gss_display_name(&mut minor, *name, &mut buffer, ptr::null_mut()) };
    let text = (major == 0).then(|| take_text(&mut buffer)).flatten();
    // SAFETY: the name is released once.
    unsafe {
        gss::gss_release_name(&mut minor, name);
    }
    text
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

struct Credential(gss::gss_cred_id_t);

// SAFETY: a GSSAPI credential handle may be used from any thread (MIT serialises its own state).
unsafe impl Send for Credential {}
// SAFETY: as above.
unsafe impl Sync for Credential {}

impl Drop for Credential {
    fn drop(&mut self) {
        let mut minor = 0;
        // SAFETY: the credential was acquired by this process and is released once.
        unsafe {
            gss::gss_release_cred(&mut minor, &mut self.0);
        }
    }
}

struct Unix {
    credential: Arc<Credential>,
    ntlm: bool,
}

pub(crate) fn open(config: &NegotiateConfig) -> Result<Opened, ProviderError> {
    let path = config.keytab.clone();
    let derived = derive(path.as_deref(), config.service_names.is_empty())?;
    let store = path
        .as_deref()
        .map(CString::new)
        .transpose()
        .map_err(|_| ProviderError::bad_value("keytab holds a NUL byte"))?;
    let key = CString::new("keytab").expect("a literal without NUL");
    let mut element = gss::gss_key_value_element_desc {
        key: key.as_ptr(),
        value: store.as_ref().map_or(ptr::null(), |value| value.as_ptr()),
    };
    let set = gss::gss_key_value_set_desc {
        count: 1,
        elements: &mut element,
    };
    let mut spnego = oid(&SPNEGO_OID);
    let mechs = gss::gss_OID_set_desc {
        count: 1,
        elements: &mut spnego,
    };
    let mut credential: gss::gss_cred_id_t = ptr::null_mut();
    let mut minor = 0;
    // SAFETY: every pointer is valid for the call; the default acceptor name takes any key of
    // the keytab; the store holds the keytab of this provider alone.
    let major = unsafe {
        gss::gss_acquire_cred_from(
            &mut minor,
            ptr::null_mut(),
            gss::_GSS_C_INDEFINITE,
            ptr::from_ref(&mechs).cast_mut(),
            gss::GSS_C_ACCEPT as i32,
            if store.is_some() { &set } else { ptr::null() },
            &mut credential,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if major != 0 {
        return Err(error::internal(&format!(
            "no acceptor credentials from the keytab (GSSAPI major {major:#x}, minor {minor})"
        )));
    }
    let held = Credential(credential);
    if !config.ntlm {
        let krb5 = oid(&KRB5_OID);
        let krb5_ms = oid(&KRB5_MS_OID);
        let mut both = [krb5, krb5_ms];
        let negotiable = gss::gss_OID_set_desc {
            count: 2,
            elements: both.as_mut_ptr(),
        };
        // SAFETY: the credential is live and the set outlives the call, which copies it.
        let major = unsafe {
            gss::gss_set_neg_mechs(&mut minor, held.0, ptr::from_ref(&negotiable).cast_mut())
        };
        if major != 0 {
            return Err(error::internal(&format!(
                "the credentials could not be limited to Kerberos (GSSAPI major {major:#x}, minor {minor})"
            )));
        }
    }
    Ok(Opened {
        acceptor: Box::new(Unix {
            credential: Arc::new(held),
            ntlm: config.ntlm,
        }),
        derived_service_names: derived,
    })
}

/// The `HTTP/` principals of the keytab, when the configuration names no service.
fn derive(configured: Option<&str>, needed: bool) -> Result<Vec<String>, ProviderError> {
    if !needed {
        return Ok(Vec::new());
    }
    let named = configured
        .map(str::to_owned)
        .or_else(|| std::env::var("KRB5_KTNAME").ok());
    let path = named.as_deref().map_or(SYSTEM_KEYTAB, |name| {
        name.strip_prefix("FILE:")
            .or_else(|| name.strip_prefix("WRFILE:"))
            .unwrap_or(name)
    });
    let bytes = std::fs::read(path).map_err(|failure| {
        ProviderError::bad_value(&format!(
            "service_names is empty and the keytab could not be read: {failure}"
        ))
    })?;
    keytab::http_principals(&bytes).map_err(|why| {
        ProviderError::bad_value(&format!("service_names is empty and the keytab {why}"))
    })
}

impl Acceptor for Unix {
    fn begin(&self) -> Result<Box<dyn Context>, ProviderError> {
        Ok(Box::new(UnixContext {
            credential: self.credential.clone(),
            context: ptr::null_mut(),
            ticket_target: None,
            ntlm: self.ntlm,
        }))
    }
}

struct UnixContext {
    credential: Arc<Credential>,
    context: gss::gss_ctx_id_t,
    /// The service name the ticket in the first token was issued for. GSSAPI names the key that
    /// opened it instead, which is one name for every service name that shares that key.
    ticket_target: Option<String>,
    /// Whether a client with no Kerberos is taken at all.
    ntlm: bool,
}

// SAFETY: a security context may move between threads; the engine never uses one from two at once.
unsafe impl Send for UnixContext {}

impl Drop for UnixContext {
    fn drop(&mut self) {
        if !self.context.is_null() {
            let mut minor = 0;
            // SAFETY: the context was made by `gss_accept_sec_context` and is deleted once.
            unsafe {
                gss::gss_delete_sec_context(&mut minor, &mut self.context, ptr::null_mut());
            }
        }
    }
}

impl UnixContext {
    fn established(&mut self, client: &mut gss::gss_name_t, ret_flags: u32) -> Established {
        let mut minor = 0;
        let mut target: gss::gss_name_t = ptr::null_mut();
        let mut lifetime = 0u32;
        let mut mech: gss::gss_OID = ptr::null_mut();
        let mut flags = 0u32;
        // SAFETY: the context is complete and every out-pointer is valid.
        let major = unsafe {
            gss::gss_inquire_context(
                &mut minor,
                self.context,
                ptr::null_mut(),
                &mut target,
                &mut lifetime,
                &mut mech,
                &mut flags,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        let inquired = major == 0;
        let opened = if inquired {
            name_text(&mut target)
        } else {
            None
        };
        Established {
            principal: name_text(client),
            // What the client's ticket says in the clear. When it cannot be read there is no
            // target, and the engine refuses a Kerberos context without one.
            target: self.ticket_target.take(),
            service_realm: opened
                .as_deref()
                .and_then(|name| name.rsplit_once('@'))
                .map(|(_, realm)| realm.to_owned()),
            opened,
            binding_reported: true,
            kerberos: inquired && is_kerberos(mech),
            bound: (flags | ret_flags) & CHANNEL_BOUND_FLAG != 0,
            expires_unix: (inquired && lifetime != gss::_GSS_C_INDEFINITE)
                .then(|| now_unix() + i64::from(lifetime)),
            ..Established::default()
        }
    }
}

impl Context for UnixContext {
    fn step(&mut self, token: &[u8], binding: Option<&[u8]>) -> Result<Progress, Refused> {
        if self.context.is_null() && !self.ntlm && ticket::offers_kerberos(token) == Some(false) {
            return Err(Refused::NotMine);
        }
        if self.ticket_target.is_none() {
            self.ticket_target = ticket::service_name(token);
        }
        let mut input = gss::gss_buffer_desc {
            length: token.len(),
            value: token.as_ptr().cast_mut().cast::<c_void>(),
        };
        let empty = || gss::gss_buffer_desc {
            length: 0,
            value: ptr::null_mut(),
        };
        let mut bindings = binding.map(|data| gss::gss_channel_bindings_struct {
            initiator_addrtype: 0,
            initiator_address: empty(),
            acceptor_addrtype: 0,
            acceptor_address: empty(),
            application_data: gss::gss_buffer_desc {
                length: data.len(),
                value: data.as_ptr().cast_mut().cast::<c_void>(),
            },
        });
        let mut minor = 0;
        let mut client: gss::gss_name_t = ptr::null_mut();
        let mut output = empty();
        let mut ret_flags = 0u32;
        let mut delegated: gss::gss_cred_id_t = ptr::null_mut();
        // SAFETY: every pointer is valid for the call; the token and the binding data are read
        // only; no delegation is asked for, and a credential delivered anyway is released below.
        let major = unsafe {
            gss::gss_accept_sec_context(
                &mut minor,
                &mut self.context,
                self.credential.0,
                &mut input,
                bindings.as_mut().map_or(ptr::null_mut(), ptr::from_mut),
                &mut client,
                ptr::null_mut(),
                &mut output,
                &mut ret_flags,
                ptr::null_mut(),
                &mut delegated,
            )
        };
        if !delegated.is_null() {
            // SAFETY: GSSAPI handed over a credential; it is released unused.
            unsafe {
                gss::gss_release_cred(&mut minor, &mut delegated);
            }
        }
        let reply = if output.value.is_null() {
            Vec::new()
        } else {
            // SAFETY: GSSAPI filled `length` bytes at `value`.
            let bytes = unsafe {
                std::slice::from_raw_parts(output.value.cast::<u8>(), output.length).to_vec()
            };
            let mut release_minor = 0;
            // SAFETY: allocated by GSSAPI, released once.
            unsafe {
                gss::gss_release_buffer(&mut release_minor, &mut output);
            }
            bytes
        };
        match major {
            0 => Ok(Progress::Done(
                reply,
                self.established(&mut client, ret_flags),
            )),
            gss::_GSS_S_CONTINUE_NEEDED => {
                let mut release_minor = 0;
                // SAFETY: a name GSSAPI may have returned is released once.
                unsafe {
                    if !client.is_null() {
                        gss::gss_release_name(&mut release_minor, &mut client);
                    }
                }
                Ok(Progress::More(reply))
            }
            gss::_GSS_S_UNAVAILABLE => Err(Refused::Failed(error::internal(&format!(
                "GSSAPI could not take the token (major {major:#x}, minor {minor})"
            )))),
            _ => Err(Refused::Rejected),
        }
    }
}
