//! GSSAPI (MIT Kerberos) as a server. Every `unsafe` of the crate on Unix is in this file.
//!
//! The service's credentials are acquired once from the keytab (a credential store of its own,
//! never the process-wide `KRB5_KTNAME`), for the SPNEGO mechanism with its negotiable mechanisms
//! set to Kerberos unless `ntlm` is on.
//!
//! The account of a ticket is in its PAC, which GSSAPI gives as attributes of the client name.
//! It is taken when the PAC's signature is by the service's key ([`signed`]).

use std::ffi::{CStr, CString, c_char, c_uint, c_void};
use std::ptr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use coqui_access::guatiao::library::ProviderError;
use libgssapi_sys as gss;

use super::Opened;
use crate::config::NegotiateConfig;
use crate::engine::{Acceptor, Account, Context, Established, Progress, Refused};
use crate::keytab;
use crate::logon_info;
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

/// The whole PAC, as an attribute of the client name.
const PAC: &[u8] = b"urn:mspac:";
/// The PAC's logon information buffer (`KERB_VALIDATION_INFO`), as the same.
const LOGON_INFO: &[u8] = b"urn:mspac:logon-info";

/// The part of libkrb5 (`krb5.h`) that checks a PAC, and GSSAPI's way to the time it is held to,
/// which `libgssapi-sys` does not bind. A code of 0 is success; the handles are opaque.
mod krb5 {
    use super::{c_char, c_uint, c_void, gss};

    #[repr(C)]
    pub(super) struct Keyblock {
        pub(super) magic: i32,
        pub(super) enctype: i32,
        pub(super) length: c_uint,
        pub(super) contents: *mut u8,
    }

    /// `krb5_keytab_entry`.
    #[repr(C)]
    pub(super) struct KeytabEntry {
        magic: i32,
        pub(super) principal: *mut c_void,
        timestamp: i32,
        vno: c_uint,
        pub(super) key: Keyblock,
    }

    impl KeytabEntry {
        pub(super) const EMPTY: Self = Self {
            magic: 0,
            principal: std::ptr::null_mut(),
            timestamp: 0,
            vno: 0,
            key: Keyblock {
                magic: 0,
                enctype: 0,
                length: 0,
                contents: std::ptr::null_mut(),
            },
        };
    }

    #[link(name = "krb5")]
    unsafe extern "C" {
        pub(super) fn krb5_init_context(context: *mut *mut c_void) -> i32;
        pub(super) fn krb5_free_context(context: *mut c_void);
        pub(super) fn krb5_parse_name(
            context: *mut c_void,
            name: *const c_char,
            principal: *mut *mut c_void,
        ) -> i32;
        pub(super) fn krb5_free_principal(context: *mut c_void, principal: *mut c_void);
        pub(super) fn krb5_principal_compare(
            context: *mut c_void,
            one: *const c_void,
            other: *const c_void,
        ) -> c_uint;
        pub(super) fn krb5_kt_resolve(
            context: *mut c_void,
            name: *const c_char,
            keytab: *mut *mut c_void,
        ) -> i32;
        pub(super) fn krb5_kt_default(context: *mut c_void, keytab: *mut *mut c_void) -> i32;
        pub(super) fn krb5_kt_close(context: *mut c_void, keytab: *mut c_void) -> i32;
        pub(super) fn krb5_kt_start_seq_get(
            context: *mut c_void,
            keytab: *mut c_void,
            cursor: *mut *mut c_void,
        ) -> i32;
        pub(super) fn krb5_kt_next_entry(
            context: *mut c_void,
            keytab: *mut c_void,
            entry: *mut KeytabEntry,
            cursor: *mut *mut c_void,
        ) -> i32;
        pub(super) fn krb5_kt_end_seq_get(
            context: *mut c_void,
            keytab: *mut c_void,
            cursor: *mut *mut c_void,
        ) -> i32;
        pub(super) fn krb5_free_keytab_entry_contents(
            context: *mut c_void,
            entry: *mut KeytabEntry,
        ) -> i32;
        pub(super) fn krb5_pac_parse(
            context: *mut c_void,
            data: *const c_void,
            length: usize,
            pac: *mut *mut c_void,
        ) -> i32;
        pub(super) fn krb5_pac_free(context: *mut c_void, pac: *mut c_void);
        pub(super) fn krb5_pac_verify(
            context: *mut c_void,
            pac: *mut c_void,
            authtime: i32,
            principal: *const c_void,
            server: *const Keyblock,
            privsvr: *const Keyblock,
        ) -> i32;
    }

    #[link(name = "gssapi_krb5")]
    unsafe extern "C" {
        pub(super) fn gsskrb5_extract_authtime_from_sec_context(
            minor: *mut u32,
            context: gss::gss_ctx_id_t,
            authtime: *mut i32,
        ) -> c_uint;
    }
}

/// A handle of libkrb5, released once in the context it was made in.
struct Handle<'a> {
    context: &'a Krb5,
    raw: *mut c_void,
    release: fn(*mut c_void, *mut c_void),
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        (self.release)(self.context.0, self.raw);
    }
}

/// A libkrb5 context.
struct Krb5(*mut c_void);

impl Drop for Krb5 {
    fn drop(&mut self) {
        // SAFETY: made by `krb5_init_context` and freed once, after every handle that borrows it.
        unsafe {
            krb5::krb5_free_context(self.0);
        }
    }
}

impl Krb5 {
    fn new() -> Option<Self> {
        let mut context = ptr::null_mut();
        // SAFETY: a valid out-pointer.
        (unsafe { krb5::krb5_init_context(&mut context) } == 0).then(|| Self(context))
    }

    fn principal(&self, name: &str) -> Option<Handle<'_>> {
        let name = CString::new(name).ok()?;
        let mut raw = ptr::null_mut();
        // SAFETY: a live context, a NUL-terminated name and an out-pointer.
        let code = unsafe { krb5::krb5_parse_name(self.0, name.as_ptr(), &mut raw) };
        (code == 0).then(|| Handle {
            context: self,
            raw,
            // SAFETY: called once, by the handle's drop.
            release: |context, raw| unsafe { krb5::krb5_free_principal(context, raw) },
        })
    }

    fn pac(&self, bytes: &[u8]) -> Option<Handle<'_>> {
        let mut raw = ptr::null_mut();
        // SAFETY: a live context, `bytes.len()` readable bytes, which are copied, an out-pointer.
        let code =
            unsafe { krb5::krb5_pac_parse(self.0, bytes.as_ptr().cast(), bytes.len(), &mut raw) };
        (code == 0).then(|| Handle {
            context: self,
            raw,
            // SAFETY: called once, by the handle's drop.
            release: |context, raw| unsafe { krb5::krb5_pac_free(context, raw) },
        })
    }

    /// The keytab the credentials were acquired from: the one named, else libkrb5's default.
    fn keytab(&self, name: Option<&CStr>) -> Option<Handle<'_>> {
        let mut raw = ptr::null_mut();
        // SAFETY: a live context, a NUL-terminated name and an out-pointer.
        let code = unsafe {
            match name {
                Some(name) => krb5::krb5_kt_resolve(self.0, name.as_ptr(), &mut raw),
                None => krb5::krb5_kt_default(self.0, &mut raw),
            }
        };
        (code == 0).then(|| Handle {
            context: self,
            raw,
            release: |context, raw| {
                // SAFETY: called once, by the handle's drop.
                unsafe { krb5::krb5_kt_close(context, raw) };
            },
        })
    }

    /// Whether `accept` takes one of the keys `keytab` holds for `service`.
    fn any_key(
        &self,
        keytab: &Handle<'_>,
        service: &Handle<'_>,
        mut accept: impl FnMut(&krb5::Keyblock) -> bool,
    ) -> bool {
        let mut cursor = ptr::null_mut();
        // SAFETY: live handles of this context and an out-pointer.
        if unsafe { krb5::krb5_kt_start_seq_get(self.0, keytab.raw, &mut cursor) } != 0 {
            return false;
        }
        let mut found = false;
        while !found {
            let mut entry = krb5::KeytabEntry::EMPTY;
            // SAFETY: as above; `entry` is filled when the answer is 0, and its contents are
            // released once, after the last use of its key.
            unsafe {
                if krb5::krb5_kt_next_entry(self.0, keytab.raw, &mut entry, &mut cursor) != 0 {
                    break;
                }
                found = krb5::krb5_principal_compare(self.0, entry.principal, service.raw) != 0
                    && accept(&entry.key);
                krb5::krb5_free_keytab_entry_contents(self.0, &mut entry);
            }
        }
        // SAFETY: the cursor of the scan begun above, ended once.
        unsafe {
            krb5::krb5_kt_end_seq_get(self.0, keytab.raw, &mut cursor);
        }
        found
    }
}

/// Whether the KDC signed `pac` for this ticket: its server signature is by a key `keytab` holds
/// for `service`, and the client name and the time inside it are the ticket's.
///
/// The answer of `krb5_pac_verify` decides; the word of GSSAPI on the attribute, `authenticated`,
/// is asked for as well and not relied on.
fn signed(
    keytab: Option<&CStr>,
    pac: &[u8],
    authtime: i32,
    client: &str,
    service: &str,
) -> Option<bool> {
    let context = Krb5::new()?;
    let pac = context.pac(pac)?;
    let client = context.principal(client)?;
    let service = context.principal(service)?;
    let keytab = context.keytab(keytab)?;
    Some(context.any_key(&keytab, &service, |key| {
        // SAFETY: live handles of this context, and a key that outlives the call.
        let code = unsafe {
            krb5::krb5_pac_verify(context.0, pac.raw, authtime, client.raw, key, ptr::null())
        };
        code == 0
    }))
}

/// Whether the client name carries the attribute `wanted`, authenticated or not; `None` when the
/// name cannot be asked.
fn carries(name: gss::gss_name_t, wanted: &[u8]) -> Option<bool> {
    let mut minor = 0;
    let mut set: gss::gss_buffer_set_t = ptr::null_mut();
    // SAFETY: a live name and an out-pointer; what is not wanted is null.
    let major = unsafe {
        gss::gss_inquire_name(&mut minor, name, ptr::null_mut(), ptr::null_mut(), &mut set)
    };
    if major != 0 {
        return None;
    }
    if set.is_null() {
        return Some(false);
    }
    // SAFETY: GSSAPI filled `count` buffers at `elements`, each of `length` bytes at `value`; the
    // set is read before it is released, once.
    unsafe {
        let found = (0..(*set).count).any(|at| {
            let element = &*(*set).elements.add(at);
            !element.value.is_null()
                && std::slice::from_raw_parts(element.value.cast::<u8>(), element.length) == wanted
        });
        gss::gss_release_buffer_set(&mut minor, &mut set);
        Some(found)
    }
}

/// The value of an attribute of the client name, only when GSSAPI says it is authenticated.
fn attribute(name: gss::gss_name_t, wanted: &'static [u8]) -> Option<Vec<u8>> {
    let empty = || gss::gss_buffer_desc {
        length: 0,
        value: ptr::null_mut(),
    };
    let mut minor = 0;
    let mut wanted = gss::gss_buffer_desc {
        length: wanted.len(),
        value: wanted.as_ptr().cast_mut().cast::<c_void>(),
    };
    let (mut authenticated, mut complete) = (0, 0);
    let (mut value, mut display) = (empty(), empty());
    // -1 asks for the first value.
    let mut more = -1;
    // SAFETY: a live name, a buffer that is only read and valid out-pointers.
    let major = unsafe {
        gss::gss_get_name_attribute(
            &mut minor,
            name,
            &mut wanted,
            &mut authenticated,
            &mut complete,
            &mut value,
            &mut display,
            &mut more,
        )
    };
    let bytes = (major == 0 && authenticated != 0 && !value.value.is_null()).then(|| {
        // SAFETY: GSSAPI filled `length` bytes at `value`.
        unsafe { std::slice::from_raw_parts(value.value.cast::<u8>(), value.length).to_vec() }
    });
    // SAFETY: both buffers are GSSAPI's or empty, and released once.
    unsafe {
        gss::gss_release_buffer(&mut minor, &mut value);
        gss::gss_release_buffer(&mut minor, &mut display);
    }
    bytes
}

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

/// A name GSSAPI returned, as text.
fn display(name: gss::gss_name_t) -> Option<String> {
    let mut minor = 0;
    let mut buffer = gss::gss_buffer_desc {
        length: 0,
        value: ptr::null_mut(),
    };
    // SAFETY: `name` is a live name; the buffer is filled and then released by `take_text`.
    let major = unsafe { gss::gss_display_name(&mut minor, name, &mut buffer, ptr::null_mut()) };
    (major == 0).then(|| take_text(&mut buffer)).flatten()
}

/// Releases a name GSSAPI returned, which is null afterwards.
fn release(name: &mut gss::gss_name_t) {
    if !name.is_null() {
        let mut minor = 0;
        // SAFETY: a live name, released once: GSSAPI sets it to null.
        unsafe {
            gss::gss_release_name(&mut minor, name);
        }
    }
}

/// A name GSSAPI returned, as text; releases it.
fn name_text(name: &mut gss::gss_name_t) -> Option<String> {
    let text = if name.is_null() { None } else { display(*name) };
    release(name);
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
    /// The keytab the credential was acquired from, when the configuration names one.
    keytab: Option<Arc<CStr>>,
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
        return Err(ProviderError::internal(&format!(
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
            return Err(ProviderError::internal(&format!(
                "the credentials could not be limited to Kerberos (GSSAPI major {major:#x}, minor {minor})"
            )));
        }
    }
    Ok(Opened {
        acceptor: Box::new(Unix {
            credential: Arc::new(held),
            keytab: store.map(Arc::from),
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
            keytab: self.keytab.clone(),
            context: ptr::null_mut(),
            ticket_target: None,
            ntlm: self.ntlm,
        }))
    }
}

struct UnixContext {
    credential: Arc<Credential>,
    keytab: Option<Arc<CStr>>,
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

/// What a ticket says of its account.
enum Record {
    /// Nothing: a realm of MIT Kerberos or Heimdal alone, or a service whose tickets go without.
    Absent,
    /// A record that is not signed for this ticket, or that does not name an account for certain.
    Refused,
    Names(Account),
}

impl UnixContext {
    /// The directory's record in the ticket of the completed context.
    fn record(
        &self,
        client: gss::gss_name_t,
        principal: Option<&str>,
        opened: Option<&str>,
    ) -> Record {
        // MIT's own KDC puts a PAC without logon information in its tickets.
        if carries(client, LOGON_INFO) == Some(false) {
            return Record::Absent;
        }
        self.account(client, principal, opened)
            .map_or(Record::Refused, Record::Names)
    }

    fn account(
        &self,
        client: gss::gss_name_t,
        principal: Option<&str>,
        opened: Option<&str>,
    ) -> Option<Account> {
        let pac = attribute(client, PAC)?;
        let logon_info = attribute(client, LOGON_INFO)?;
        let (mut minor, mut authtime) = (0, 0);
        // SAFETY: the context is complete and every out-pointer is valid.
        let major = unsafe {
            krb5::gsskrb5_extract_authtime_from_sec_context(&mut minor, self.context, &mut authtime)
        };
        let signed =
            major == 0 && signed(self.keytab.as_deref(), &pac, authtime, principal?, opened?)?;
        signed.then(|| logon_info::account(&logon_info)).flatten()
    }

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
        let kerberos = inquired && is_kerberos(mech);
        let (principal, record) = if client.is_null() {
            (None, Record::Refused)
        } else {
            let principal = display(*client);
            let record = self.record(*client, principal.as_deref(), opened.as_deref());
            (principal, record)
        };
        release(client);
        let mut established = Established {
            principal,
            // What the client's ticket says in the clear. When it cannot be read there is no
            // target, and the engine refuses a Kerberos context without one.
            target: self.ticket_target.take(),
            service_realm: opened
                .as_deref()
                .and_then(|name| name.rsplit_once('@'))
                .map(|(_, realm)| realm.to_owned()),
            opened,
            binding_reported: true,
            kerberos,
            bound: (flags | ret_flags) & CHANNEL_BOUND_FLAG != 0,
            expires_unix: (inquired && lifetime != gss::_GSS_C_INDEFINITE)
                .then(|| now_unix() + i64::from(lifetime)),
            ..Established::default()
        };
        if kerberos {
            match record {
                Record::Absent => (),
                Record::Refused => established.take_record(None),
                Record::Names(account) => established.take_record(Some(account)),
            }
        }
        established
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
                release(&mut client);
                Ok(Progress::More(reply))
            }
            gss::_GSS_S_UNAVAILABLE => Err(Refused::Failed(ProviderError::internal(&format!(
                "GSSAPI could not take the token (major {major:#x}, minor {minor})"
            )))),
            _ => Err(Refused::Rejected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "alice@COQUI.TEST";
    const SERVICE: &str = "HTTP/localhost@COQUI.TEST";
    const OTHER: &str = "HOST/localhost@COQUI.TEST";
    const AUTHTIME: i32 = 1_700_000_000;
    const LOGON_INFORMATION: &[u8] = b"what the directory says of the account";
    const AES128: i32 = 17;
    const AES256: i32 = 18;

    /// `krb5_data`.
    #[repr(C)]
    struct Data {
        magic: i32,
        length: c_uint,
        data: *mut c_char,
    }

    #[link(name = "krb5")]
    unsafe extern "C" {
        fn krb5_pac_init(context: *mut c_void, pac: *mut *mut c_void) -> i32;
        fn krb5_pac_add_buffer(
            context: *mut c_void,
            pac: *mut c_void,
            kind: u32,
            data: *const Data,
        ) -> i32;
        fn krb5_pac_sign(
            context: *mut c_void,
            pac: *mut c_void,
            authtime: i32,
            principal: *const c_void,
            server: *const krb5::Keyblock,
            privsvr: *const krb5::Keyblock,
            data: *mut Data,
        ) -> i32;
        fn krb5_free_data_contents(context: *mut c_void, data: *mut Data);
    }

    /// A key the test makes up: its principal, version and encryption type.
    struct Key {
        principal: &'static str,
        version: u8,
        kind: i32,
        bytes: Vec<u8>,
    }

    fn key(principal: &'static str, version: u8, kind: i32, fill: u8) -> Key {
        Key {
            principal,
            version,
            kind,
            bytes: vec![fill; if kind == AES128 { 16 } else { 32 }],
        }
    }

    /// Another service's key, then two versions of the service's, each of two types.
    fn keys() -> Vec<Key> {
        vec![
            key(OTHER, 1, AES256, 1),
            key(SERVICE, 1, AES128, 2),
            key(SERVICE, 1, AES256, 3),
            key(SERVICE, 2, AES128, 4),
            key(SERVICE, 2, AES256, 5),
        ]
    }

    /// An MIT keytab (version 0x0502) of `keys`, in that order.
    fn keytab(directory: &std::path::Path, keys: &[Key]) -> CString {
        let mut file = vec![5, 2];
        for key in keys {
            let (name, realm) = key.principal.split_once('@').unwrap();
            let parts: Vec<&str> = name.split('/').collect();
            let mut entry = (parts.len() as u16).to_be_bytes().to_vec();
            for text in std::iter::once(realm).chain(parts) {
                entry.extend((text.len() as u16).to_be_bytes());
                entry.extend(text.as_bytes());
            }
            // The name's type (a principal), the time, the version, the key.
            entry.extend([0, 0, 0, 1, 0, 0, 0, 0, key.version]);
            entry.extend((key.kind as u16).to_be_bytes());
            entry.extend((key.bytes.len() as u16).to_be_bytes());
            entry.extend(&key.bytes);
            file.extend((entry.len() as i32).to_be_bytes());
            file.extend(entry);
        }
        let path = directory.join("svc.keytab");
        std::fs::write(&path, file).unwrap();
        CString::new(path.to_str().unwrap()).unwrap()
    }

    /// A PAC for `CLIENT`'s ticket of `AUTHTIME`, signed with `key`.
    fn pac(key: &Key) -> Vec<u8> {
        let context = Krb5::new().unwrap();
        let client = context.principal(CLIENT).unwrap();
        let mut raw = ptr::null_mut();
        // SAFETY: a live context and an out-pointer.
        assert_eq!(unsafe { krb5_pac_init(context.0, &mut raw) }, 0);
        let pac = Handle {
            context: &context,
            raw,
            // SAFETY: called once, by the handle's drop.
            release: |context, raw| unsafe { krb5::krb5_pac_free(context, raw) },
        };
        let buffer = Data {
            magic: 0,
            length: LOGON_INFORMATION.len() as c_uint,
            data: LOGON_INFORMATION.as_ptr().cast_mut().cast(),
        };
        let block = krb5::Keyblock {
            magic: 0,
            enctype: key.kind,
            length: key.bytes.len() as c_uint,
            contents: key.bytes.as_ptr().cast_mut(),
        };
        let mut signed = Data {
            magic: 0,
            length: 0,
            data: ptr::null_mut(),
        };
        // SAFETY: live handles of this context; the buffer and the key are read only; the answer
        // is copied before it is released, once. 1 is the logon information's type.
        unsafe {
            assert_eq!(krb5_pac_add_buffer(context.0, pac.raw, 1, &buffer), 0);
            let code = krb5_pac_sign(
                context.0,
                pac.raw,
                AUTHTIME,
                client.raw,
                &block,
                &block,
                &mut signed,
            );
            assert_eq!(code, 0);
            let bytes =
                std::slice::from_raw_parts(signed.data.cast::<u8>(), signed.length as usize)
                    .to_vec();
            krb5_free_data_contents(context.0, &mut signed);
            bytes
        }
    }

    #[test]
    fn a_pac_signed_with_any_key_of_the_service_is_signed() {
        let directory = tempfile::tempdir().unwrap();
        let keys = keys();
        let keytab = keytab(directory.path(), &keys);
        for key in keys.iter().filter(|key| key.principal == SERVICE) {
            assert_eq!(
                signed(Some(&keytab), &pac(key), AUTHTIME, CLIENT, SERVICE),
                Some(true),
                "version {} of type {}",
                key.version,
                key.kind
            );
        }
    }

    #[test]
    fn a_pac_of_another_ticket_or_another_key_is_not_signed() {
        let directory = tempfile::tempdir().unwrap();
        let keys = keys();
        let keytab = keytab(directory.path(), &keys);
        let whole = pac(&keys[2]);
        let answer =
            |pac: &[u8], authtime, client| signed(Some(&keytab), pac, authtime, client, SERVICE);
        assert_eq!(answer(&whole, AUTHTIME, CLIENT), Some(true));
        assert_eq!(answer(&whole, AUTHTIME + 1, CLIENT), Some(false), "time");
        assert_eq!(
            answer(&whole, AUTHTIME, "clive@COQUI.TEST"),
            Some(false),
            "client"
        );
        // The keytab holds this key, for a service the ticket is not for.
        assert_eq!(answer(&pac(&keys[0]), AUTHTIME, CLIENT), Some(false), "key");
        // And a key it does not hold.
        let unknown = key(SERVICE, 3, AES256, 6);
        assert_eq!(answer(&pac(&unknown), AUTHTIME, CLIENT), Some(false));

        let at = whole
            .windows(LOGON_INFORMATION.len())
            .position(|window| window == LOGON_INFORMATION)
            .expect("the buffer is inside");
        for byte in at..at + LOGON_INFORMATION.len() {
            let mut changed = whole.clone();
            changed[byte] ^= 1;
            assert_eq!(answer(&changed, AUTHTIME, CLIENT), Some(false), "{byte}");
        }
    }
}
