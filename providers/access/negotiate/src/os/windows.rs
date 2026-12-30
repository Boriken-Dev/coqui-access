//! SSPI: the `Negotiate` package as a server. Every `unsafe` of the crate is in this file.

use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;

use coqui_access::guatiao::library::ProviderError;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NONE_MAPPED, GetLastError, HANDLE, LocalFree, SEC_E_INSUFFICIENT_MEMORY,
    SEC_E_INTERNAL_ERROR, SEC_E_NO_CREDENTIALS, SEC_E_OK, SEC_E_SECPKG_NOT_FOUND,
    SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    ASC_REQ_ALLOCATE_MEMORY, ASC_REQ_CONNECTION, AcceptSecurityContext, AcquireCredentialsHandleW,
    DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle, QueryContextAttributesW,
    QuerySecurityContextToken, SEC_CHANNEL_BINDINGS, SEC_CHANNEL_BINDINGS_RESULT,
    SEC_CHANNEL_BINDINGS_RESULT_VALID_MATCHED, SEC_WINNT_AUTH_IDENTITY_EXW,
    SEC_WINNT_AUTH_IDENTITY_VERSION, SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_CHANNEL_BINDINGS_RESULT,
    SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_CLIENT_SPECIFIED_TARGET, SECPKG_ATTR_LIFESPAN,
    SECPKG_ATTR_NAMES, SECPKG_ATTR_NATIVE_NAMES, SECPKG_ATTR_NEGOTIATION_INFO, SECPKG_CRED_INBOUND,
    SecBuffer, SecBufferDesc, SecPkgContext_ClientSpecifiedTarget, SecPkgContext_Lifespan,
    SecPkgContext_NamesW, SecPkgContext_NativeNamesW, SecPkgContext_NegotiationInfoW,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, PSID, SID_NAME_USE, SidTypeComputer, SidTypeUser,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsDomain, ComputerNameDnsFullyQualified, GetComputerNameExW,
};

use super::Opened;
use crate::config::NegotiateConfig;
use crate::engine::{Acceptor, Account, Context, Established, Progress, Refused};

/// `SECURITY_NATIVE_DREP`.
const NATIVE_DREP: u32 = 0x10;
/// `SEC_WINNT_AUTH_IDENTITY_UNICODE`.
const AUTH_IDENTITY_UNICODE: u32 = 2;
/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_EPOCH_SECONDS: i64 = 11_644_473_600;

/// The service's inbound credentials, shared by every context.
struct Credentials(SecHandle);

// SAFETY: an SSPI credentials handle may be used from any thread; a call on one handle is
// serialised by SSPI itself.
unsafe impl Send for Credentials {}
// SAFETY: as above.
unsafe impl Sync for Credentials {}

impl Drop for Credentials {
    fn drop(&mut self) {
        // SAFETY: the handle came from `AcquireCredentialsHandleW` and is freed once, here.
        unsafe {
            FreeCredentialsHandle(&self.0);
        }
    }
}

struct Windows {
    credentials: Arc<Credentials>,
    service_realm: Option<String>,
    machine_accounts: bool,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
///
/// `pointer` is null or points at a NUL-terminated UTF-16 string.
unsafe fn read_wide(pointer: *const u16) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    let mut length = 0;
    // SAFETY: the caller promises a NUL terminator, which stops the walk.
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read from the same allocation.
    let units = unsafe { std::slice::from_raw_parts(pointer, length) };
    Some(String::from_utf16_lossy(units))
}

fn computer_name(format: i32) -> Option<String> {
    let mut size = 0u32;
    // SAFETY: a null buffer with size 0 asks for the length needed.
    unsafe {
        GetComputerNameExW(format, ptr::null_mut(), &mut size);
    }
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u16; size as usize + 1];
    let mut size = buffer.len() as u32;
    // SAFETY: `buffer` holds `size` units.
    let ok = unsafe { GetComputerNameExW(format, buffer.as_mut_ptr(), &mut size) };
    (ok != 0 && size > 0).then(|| String::from_utf16_lossy(&buffer[..size as usize]))
}

pub(crate) fn open(config: &NegotiateConfig) -> Result<Opened, ProviderError> {
    if config.keytab.is_some() {
        return Err(ProviderError::unsupported(
            "keytab names a Unix keytab; Windows holds the service's key itself",
        ));
    }
    let package = wide("Negotiate");
    let mut handle = SecHandle::default();
    let mut expiry = 0i64;
    // With NTLM off the package list says so (`!NTLM`), so SPNEGO never picks it; where the
    // package refuses a list the credentials are the plain ones, and a context that completes on
    // NTLM is `Unknown` all the same.
    let mut list = wide("!NTLM");
    let identity = SEC_WINNT_AUTH_IDENTITY_EXW {
        Version: SEC_WINNT_AUTH_IDENTITY_VERSION,
        Length: std::mem::size_of::<SEC_WINNT_AUTH_IDENTITY_EXW>() as u32,
        Flags: AUTH_IDENTITY_UNICODE,
        PackageList: list.as_mut_ptr(),
        PackageListLength: (list.len() - 1) as u32,
        ..SEC_WINNT_AUTH_IDENTITY_EXW::default()
    };
    let acquire = |auth: *const c_void, handle: &mut SecHandle, expiry: &mut i64| {
        // SAFETY: every pointer is valid for the call; the credentials are the process's own
        // inbound ones, which for a service account are the machine's or the service's; `auth`
        // is null or the identity above, which outlives the call.
        unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_INBOUND,
                ptr::null(),
                auth,
                None,
                ptr::null(),
                handle,
                expiry,
            )
        }
    };
    let mut status = if config.ntlm {
        acquire(ptr::null(), &mut handle, &mut expiry)
    } else {
        acquire(ptr::from_ref(&identity).cast(), &mut handle, &mut expiry)
    };
    if status != SEC_E_OK && !config.ntlm {
        handle = SecHandle::default();
        status = acquire(ptr::null(), &mut handle, &mut expiry);
    }
    if status != SEC_E_OK {
        return Err(ProviderError::internal(&format!(
            "the Negotiate package gave no inbound credentials (status {status:#x})"
        )));
    }
    let derived = computer_name(ComputerNameDnsFullyQualified)
        .map(|name| vec![format!("HTTP/{name}")])
        .unwrap_or_default();
    let service_realm = computer_name(ComputerNameDnsDomain)
        .filter(|domain| !domain.is_empty())
        .map(|domain| domain.to_uppercase());
    Ok(Opened {
        acceptor: Box::new(Windows {
            credentials: Arc::new(Credentials(handle)),
            service_realm,
            machine_accounts: config.machine_accounts,
        }),
        derived_service_names: derived,
    })
}

impl Acceptor for Windows {
    fn begin(&self) -> Result<Box<dyn Context>, ProviderError> {
        Ok(Box::new(WindowsContext {
            credentials: self.credentials.clone(),
            handle: SecHandle::default(),
            started: false,
            service_realm: self.service_realm.clone(),
            machine_accounts: self.machine_accounts,
        }))
    }
}

struct WindowsContext {
    credentials: Arc<Credentials>,
    handle: SecHandle,
    started: bool,
    service_realm: Option<String>,
    machine_accounts: bool,
}

/// An access token, closed on drop.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle was given to this process to close, and is closed once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl Token {
    /// The user of the token.
    fn user(&self) -> Option<User> {
        let mut length = 0u32;
        // SAFETY: a null buffer asks for the length.
        unsafe {
            GetTokenInformation(self.0, TokenUser, ptr::null_mut(), 0, &mut length);
        }
        let mut buffer = vec![0u8; length as usize];
        // SAFETY: `buffer` holds `length` bytes.
        let ok = unsafe {
            GetTokenInformation(
                self.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        };
        (ok != 0 && buffer.len() >= std::mem::size_of::<TOKEN_USER>()).then_some(User(buffer))
    }
}

/// What `GetTokenInformation` wrote for `TokenUser`: a `TOKEN_USER` and the security identifier it
/// points at, in one buffer.
struct User(Vec<u8>);

impl User {
    /// The security identifier, which lives as long as the buffer.
    fn sid(&self) -> PSID {
        // SAFETY: the buffer holds a whole `TOKEN_USER`, as `Token::user` checked.
        unsafe { ptr::read_unaligned(self.0.as_ptr().cast::<TOKEN_USER>()) }
            .User
            .Sid
    }

    /// The security identifier as `S-1-5-...`.
    fn text(&self) -> Option<String> {
        let mut string = ptr::null_mut();
        // SAFETY: a valid identifier and an out-pointer; the string it allocates is read, then
        // released once.
        unsafe {
            if ConvertSidToStringSidW(self.sid(), &mut string) == 0 {
                return None;
            }
            let text = read_wide(string);
            LocalFree(string.cast());
            text
        }
    }

    /// The account of the user, or `None` for one that has no name or is not a person's or a
    /// machine's.
    fn account(&self, machine_accounts: bool) -> Result<Option<Account>, Refused> {
        // SAFETY: the identifier is valid while `self` is.
        let Some((domain, name)) = (unsafe { account_name(self.sid(), machine_accounts) })? else {
            return Ok(None);
        };
        Ok(self.text().map(|sid| Account { name, domain, sid }))
    }
}

/// Whether a name of this kind is an account's that may sign in.
fn signs_in(kind: SID_NAME_USE, machine_accounts: bool) -> bool {
    kind == SidTypeUser || (kind == SidTypeComputer && machine_accounts)
}

/// What a failed lookup of an identifier says: there is no such account, or it could not be found
/// out. Windows gives the first for some network time-outs too; both take nobody.
fn not_looked_up(code: u32) -> Result<(), Refused> {
    if code == ERROR_NONE_MAPPED {
        return Ok(());
    }
    Err(Refused::Failed(ProviderError::internal(&format!(
        "the account of the client's token could not be looked up (error {code})"
    ))))
}

/// The domain and the name of the account an identifier belongs to, as this machine's domain knows
/// them. May ask a domain controller.
///
/// # Safety
///
/// `sid` points at a valid security identifier.
unsafe fn account_name(
    sid: PSID,
    machine_accounts: bool,
) -> Result<Option<(String, String)>, Refused> {
    // A user name takes at most 256 units and a domain name 255.
    let (mut name, mut domain) = ([0u16; 512], [0u16; 512]);
    let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: the caller's identifier, two buffers of the lengths given and valid out-pointers. A
    // null system name asks this machine, which asks its domain.
    let (found, code) = unsafe {
        let found = LookupAccountSidW(
            ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        );
        (found != 0, GetLastError())
    };
    if !found {
        return not_looked_up(code).map(|()| None);
    }
    if !signs_in(kind, machine_accounts) {
        return Ok(None);
    }
    let text =
        |buffer: &[u16], length: u32| String::from_utf16(buffer.get(..length as usize)?).ok();
    Ok(text(&domain, domain_length).zip(text(&name, name_length)))
}

// SAFETY: a security context handle may move between threads; the engine never uses one from two
// at once.
unsafe impl Send for WindowsContext {}

impl Drop for WindowsContext {
    fn drop(&mut self) {
        if self.started {
            // SAFETY: the handle was made by `AcceptSecurityContext` and is deleted once, here.
            unsafe {
                DeleteSecurityContext(&self.handle);
            }
        }
    }
}

/// A `SEC_CHANNEL_BINDINGS` header followed by the application data it names.
fn bindings_block(application_data: &[u8]) -> Vec<u8> {
    let header = std::mem::size_of::<SEC_CHANNEL_BINDINGS>();
    let mut block = vec![0u8; header];
    let fields = SEC_CHANNEL_BINDINGS {
        cbApplicationDataLength: application_data.len() as u32,
        dwApplicationDataOffset: header as u32,
        ..SEC_CHANNEL_BINDINGS::default()
    };
    // SAFETY: `block` holds `header` bytes and `SEC_CHANNEL_BINDINGS` is plain data.
    unsafe {
        ptr::copy_nonoverlapping(
            ptr::from_ref(&fields).cast::<u8>(),
            block.as_mut_ptr(),
            header,
        );
    }
    block.extend_from_slice(application_data);
    block
}

impl WindowsContext {
    /// One attribute of the completed context.
    fn query<T: Default>(&self, attribute: u32) -> Option<T> {
        let mut value = T::default();
        // SAFETY: `value` is the structure `attribute` fills, and the handle is a live context.
        let status = unsafe {
            QueryContextAttributesW(&self.handle, attribute, ptr::from_mut(&mut value).cast())
        };
        (status == SEC_E_OK).then_some(value)
    }

    fn established(&self, bound: bool, binding_reported: bool) -> Result<Established, Refused> {
        let mut established = Established {
            bound,
            binding_reported,
            service_realm: self.service_realm.clone(),
            ..Established::default()
        };
        if let Some(info) =
            self.query::<SecPkgContext_NegotiationInfoW>(SECPKG_ATTR_NEGOTIATION_INFO)
            && !info.PackageInfo.is_null()
        {
            // SAFETY: SSPI filled `PackageInfo` with a package description whose name is a
            // NUL-terminated string; both are freed once.
            unsafe {
                let name = read_wide((*info.PackageInfo).Name);
                established.kerberos =
                    name.is_some_and(|name| name.eq_ignore_ascii_case("Kerberos"));
                FreeContextBuffer(info.PackageInfo.cast());
            }
        }
        if established.kerberos
            && let Some(native) = self.query::<SecPkgContext_NativeNamesW>(SECPKG_ATTR_NATIVE_NAMES)
        {
            // SAFETY: SSPI allocated both strings; each is freed once.
            unsafe {
                established.principal = read_wide(native.sClientName);
                FreeContextBuffer(native.sClientName.cast());
                FreeContextBuffer(native.sServerName.cast());
            }
        }
        if let Some(target) =
            self.query::<SecPkgContext_ClientSpecifiedTarget>(SECPKG_ATTR_CLIENT_SPECIFIED_TARGET)
        {
            // SAFETY: SSPI allocated the string; freed once.
            unsafe {
                established.target = read_wide(target.sTargetName);
                FreeContextBuffer(target.sTargetName.cast());
            }
        }
        if let Some(span) = self.query::<SecPkgContext_Lifespan>(SECPKG_ATTR_LIFESPAN)
            && span.tsExpiry > 0
            && span.tsExpiry != i64::MAX
        {
            established.expires_unix = Some(span.tsExpiry / 10_000_000 - FILETIME_EPOCH_SECONDS);
        }
        let user = self.token().and_then(|token| token.user());
        if established.kerberos {
            // Windows makes the token from the ticket's record. No status is documented to mean that
            // a context has no token, so none is a record that could not be taken.
            let account = match &user {
                Some(user) => user.account(self.machine_accounts)?,
                None => None,
            };
            established.take_record(account);
        } else {
            if let Some(names) = self.query::<SecPkgContext_NamesW>(SECPKG_ATTR_NAMES) {
                // SAFETY: SSPI allocated the string; freed once.
                unsafe {
                    established.downlevel = read_wide(names.sUserName);
                    FreeContextBuffer(names.sUserName.cast());
                }
            }
            established.sid = user.and_then(|user| user.text());
        }
        Ok(established)
    }

    /// The token of the client, which the context completed for.
    fn token(&self) -> Option<Token> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: a live context; `token` receives a handle to close.
        let status =
            unsafe { QuerySecurityContextToken(&self.handle, ptr::from_mut(&mut token).cast()) };
        (status == SEC_E_OK).then_some(Token(token))
    }
}

impl Context for WindowsContext {
    fn step(&mut self, token: &[u8], binding: Option<&[u8]>) -> Result<Progress, Refused> {
        let mut input_token = token.to_vec();
        let mut block = binding.map(bindings_block);
        let mut inputs = vec![SecBuffer {
            cbBuffer: input_token.len() as u32,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: input_token.as_mut_ptr().cast(),
        }];
        if let Some(block) = block.as_mut() {
            inputs.push(SecBuffer {
                cbBuffer: block.len() as u32,
                BufferType: SECBUFFER_CHANNEL_BINDINGS,
                pvBuffer: block.as_mut_ptr().cast(),
            });
        }
        let input = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: inputs.len() as u32,
            pBuffers: inputs.as_mut_ptr(),
        };
        let mut result = SEC_CHANNEL_BINDINGS_RESULT::default();
        let mut outputs = [
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: ptr::null_mut(),
            },
            SecBuffer {
                cbBuffer: std::mem::size_of::<SEC_CHANNEL_BINDINGS_RESULT>() as u32,
                BufferType: SECBUFFER_CHANNEL_BINDINGS_RESULT,
                pvBuffer: ptr::from_mut(&mut result).cast(),
            },
        ];
        let mut output = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: if binding.is_some() { 2 } else { 1 },
            pBuffers: outputs.as_mut_ptr(),
        };
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        let previous: *const SecHandle = if self.started {
            &self.handle
        } else {
            ptr::null()
        };
        // SAFETY: every descriptor and buffer outlives the call; `previous` is null on the first
        // leg and the context made by it after; SSPI allocates the output token
        // (`ASC_REQ_ALLOCATE_MEMORY`), which is copied and freed below.
        let status = unsafe {
            AcceptSecurityContext(
                &self.credentials.0,
                previous,
                &input,
                ASC_REQ_CONNECTION | ASC_REQ_ALLOCATE_MEMORY,
                NATIVE_DREP,
                &mut self.handle,
                &mut output,
                &mut attributes,
                &mut expiry,
            )
        };
        // A context exists from the first call that did not fail outright.
        if status >= 0 {
            self.started = true;
        }
        let reply = if outputs[0].pvBuffer.is_null() {
            Vec::new()
        } else {
            // SAFETY: SSPI allocated `cbBuffer` bytes at `pvBuffer`; freed once.
            unsafe {
                let reply = std::slice::from_raw_parts(
                    outputs[0].pvBuffer.cast::<u8>(),
                    outputs[0].cbBuffer as usize,
                )
                .to_vec();
                FreeContextBuffer(outputs[0].pvBuffer);
                reply
            }
        };
        match status {
            SEC_I_CONTINUE_NEEDED => Ok(Progress::More(reply)),
            SEC_E_OK => {
                let bound = binding.is_some()
                    && result.flags & SEC_CHANNEL_BINDINGS_RESULT_VALID_MATCHED != 0;
                // The result buffer starts at zero and every value SSPI writes is a flag, so
                // zero after a call that was given a binding is a buffer it left alone.
                let reported = binding.is_some() && result.flags != 0;
                Ok(Progress::Done(reply, self.established(bound, reported)?))
            }
            SEC_E_INSUFFICIENT_MEMORY
            | SEC_E_INTERNAL_ERROR
            | SEC_E_NO_CREDENTIALS
            | SEC_E_SECPKG_NOT_FOUND => Err(Refused::Failed(ProviderError::internal(&format!(
                "the Negotiate package could not take the token (status {status:#x})"
            )))),
            _ => Err(Refused::Rejected),
        }
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Authentication::Identity::{
        GetUserNameExW, NameSamCompatible,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{SidTypeAlias, SidTypeGroup, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::*;

    /// The names an identifier in text gives.
    fn named(sid: &str) -> Result<Option<(String, String)>, Refused> {
        let text = wide(sid);
        let mut parsed = ptr::null_mut();
        // SAFETY: NUL-terminated text and an out-pointer; the identifier is released once, after
        // its use.
        unsafe {
            assert_ne!(ConvertStringSidToSidW(text.as_ptr(), &mut parsed), 0);
            let answer = account_name(parsed, true);
            LocalFree(parsed.cast());
            answer
        }
    }

    /// The failures name nobody: the user is the one who runs the tests.
    #[test]
    fn the_processs_own_token_names_the_user_the_system_does() {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: the process's own token, opened to be read, with a valid out-pointer.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) };
        assert_ne!(opened, 0);
        let user = Token(handle).user().expect("a token has a user");
        let Ok(Some(account)) = user.account(false) else {
            panic!("the user of this process has no account name");
        };
        let mut buffer = [0u16; 512];
        let mut length = buffer.len() as u32;
        // SAFETY: a buffer of `length` units.
        let named = unsafe { GetUserNameExW(NameSamCompatible, buffer.as_mut_ptr(), &mut length) };
        assert!(named, "the system names the user");
        let system = String::from_utf16(&buffer[..length as usize]).unwrap();
        let ours = format!("{}\\{}", account.domain, account.name);
        assert!(ours.eq_ignore_ascii_case(&system), "another name");
        assert!(account.sid.starts_with("S-1-"));
    }

    #[test]
    fn a_group_and_an_identifier_of_nobody_name_no_account() {
        // The administrators' group, and an identifier of the built-in domain nobody has.
        for sid in ["S-1-5-32-544", "S-1-5-32-9999"] {
            assert!(matches!(named(sid), Ok(None)), "{sid}");
        }
    }

    #[test]
    fn a_machine_signs_in_where_machine_accounts_do_and_a_group_never() {
        assert!(signs_in(SidTypeUser, false));
        assert!(!signs_in(SidTypeComputer, false) && signs_in(SidTypeComputer, true));
        for kind in [SidTypeGroup, SidTypeAlias, 0] {
            assert!(!signs_in(kind, true), "{kind}");
        }
    }

    #[test]
    fn a_lookup_that_could_not_be_done_is_a_failure_and_no_account_is_not() {
        assert!(not_looked_up(ERROR_NONE_MAPPED).is_ok());
        // RPC_S_SERVER_UNAVAILABLE, ERROR_TRUSTED_DOMAIN_FAILURE, ERROR_INSUFFICIENT_BUFFER.
        for code in [1722, 1788, 122] {
            assert!(
                matches!(not_looked_up(code), Err(Refused::Failed(_))),
                "{code}"
            );
        }
    }
}
