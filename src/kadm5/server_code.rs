/// The ovk error table base: `kadm_err.et` numbers its `error_code` lines from
/// here (`ERROR_TABLE_BASE_ovk`, the table name `ovk` packed by `et_compile`).
const ERROR_TABLE_BASE: u32 = 43_787_520;

/// A kadmind refusal named by MIT's `kadm_err.et` table (krb5-1.22.2-final,
/// `src/lib/kadm5/kadm_err.et`).
///
/// [`ServerCode::from_wire`] names the `kadm5_ret_t` a refused call carries
/// ([`crate::error::Kadm5::Server`]); a code outside the table, such as a
/// system `errno`, is [`Self::Other`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ServerCode {
    /// `KADM5_FAILURE`.
    Failure,
    /// `KADM5_AUTH_GET`.
    AuthGet,
    /// `KADM5_AUTH_ADD`.
    AuthAdd,
    /// `KADM5_AUTH_MODIFY`.
    AuthModify,
    /// `KADM5_AUTH_DELETE`.
    AuthDelete,
    /// `KADM5_AUTH_INSUFFICIENT`.
    AuthInsufficient,
    /// `KADM5_BAD_DB`.
    BadDb,
    /// `KADM5_DUP`.
    Dup,
    /// `KADM5_RPC_ERROR`.
    RpcError,
    /// `KADM5_NO_SRV`.
    NoSrv,
    /// `KADM5_BAD_HIST_KEY`.
    BadHistKey,
    /// `KADM5_NOT_INIT`.
    NotInit,
    /// `KADM5_UNK_PRINC`.
    UnkPrinc,
    /// `KADM5_UNK_POLICY`.
    UnkPolicy,
    /// `KADM5_BAD_MASK`.
    BadMask,
    /// `KADM5_BAD_CLASS`.
    BadClass,
    /// `KADM5_BAD_LENGTH`.
    BadLength,
    /// `KADM5_BAD_POLICY`.
    BadPolicy,
    /// `KADM5_BAD_PRINCIPAL`.
    BadPrincipal,
    /// `KADM5_BAD_AUX_ATTR`.
    BadAuxAttr,
    /// `KADM5_BAD_HISTORY`.
    BadHistory,
    /// `KADM5_BAD_MIN_PASS_LIFE`.
    BadMinPassLife,
    /// `KADM5_PASS_Q_TOOSHORT`.
    PassQTooshort,
    /// `KADM5_PASS_Q_CLASS`.
    PassQClass,
    /// `KADM5_PASS_Q_DICT`.
    PassQDict,
    /// `KADM5_PASS_REUSE`.
    PassReuse,
    /// `KADM5_PASS_TOOSOON`.
    PassToosoon,
    /// `KADM5_POLICY_REF`.
    PolicyRef,
    /// `KADM5_INIT`.
    Init,
    /// `KADM5_BAD_PASSWORD`.
    BadPassword,
    /// `KADM5_PROTECT_PRINCIPAL`.
    ProtectPrincipal,
    /// `KADM5_BAD_SERVER_HANDLE`.
    BadServerHandle,
    /// `KADM5_BAD_STRUCT_VERSION`.
    BadStructVersion,
    /// `KADM5_OLD_STRUCT_VERSION`.
    OldStructVersion,
    /// `KADM5_NEW_STRUCT_VERSION`.
    NewStructVersion,
    /// `KADM5_BAD_API_VERSION`.
    BadApiVersion,
    /// `KADM5_OLD_LIB_API_VERSION`.
    OldLibApiVersion,
    /// `KADM5_OLD_SERVER_API_VERSION`.
    OldServerApiVersion,
    /// `KADM5_NEW_LIB_API_VERSION`.
    NewLibApiVersion,
    /// `KADM5_NEW_SERVER_API_VERSION`.
    NewServerApiVersion,
    /// `KADM5_SECURE_PRINC_MISSING`.
    SecurePrincMissing,
    /// `KADM5_NO_RENAME_SALT`.
    NoRenameSalt,
    /// `KADM5_BAD_CLIENT_PARAMS`.
    BadClientParams,
    /// `KADM5_BAD_SERVER_PARAMS`.
    BadServerParams,
    /// `KADM5_AUTH_LIST`.
    AuthList,
    /// `KADM5_AUTH_CHANGEPW`.
    AuthChangepw,
    /// `KADM5_GSS_ERROR`.
    GssError,
    /// `KADM5_BAD_TL_TYPE`.
    BadTlType,
    /// `KADM5_MISSING_CONF_PARAMS`.
    MissingConfParams,
    /// `KADM5_BAD_SERVER_NAME`.
    BadServerName,
    /// `KADM5_AUTH_SETKEY`.
    AuthSetkey,
    /// `KADM5_SETKEY_DUP_ENCTYPES`.
    SetkeyDupEnctypes,
    /// `KADM5_SETV4KEY_INVAL_ENCTYPE`.
    Setv4keyInvalEnctype,
    /// `KADM5_SETKEY3_ETYPE_MISMATCH`.
    Setkey3EtypeMismatch,
    /// `KADM5_MISSING_KRB5_CONF_PARAMS`.
    MissingKrb5ConfParams,
    /// `KADM5_XDR_FAILURE`.
    XdrFailure,
    /// `KADM5_CANT_RESOLVE`.
    CantResolve,
    /// `KADM5_PASS_Q_GENERIC`.
    PassQGeneric,
    /// `KADM5_BAD_KEYSALTS`.
    BadKeysalts,
    /// `KADM5_SETKEY_BAD_KVNO`.
    SetkeyBadKvno,
    /// `KADM5_AUTH_EXTRACT`.
    AuthExtract,
    /// `KADM5_PROTECT_KEYS`.
    ProtectKeys,
    /// `KADM5_AUTH_INITIAL`.
    AuthInitial,
    /// `KADM5_ALIAS_REALM`.
    AliasRealm,
    /// A code that is not in the table, with its number.
    Other(u32),
}

/// The table in the order of `kadm_err.et`: the position is the offset from
/// [`ERROR_TABLE_BASE`].
const SERVER_CODES: [(ServerCode, &str); 64] = [
    (
        ServerCode::Failure,
        "Operation failed for unspecified reason",
    ),
    (ServerCode::AuthGet, "Operation requires ``get'' privilege"),
    (ServerCode::AuthAdd, "Operation requires ``add'' privilege"),
    (
        ServerCode::AuthModify,
        "Operation requires ``modify'' privilege",
    ),
    (
        ServerCode::AuthDelete,
        "Operation requires ``delete'' privilege",
    ),
    (
        ServerCode::AuthInsufficient,
        "Insufficient authorization for operation",
    ),
    (ServerCode::BadDb, "Database inconsistency detected"),
    (ServerCode::Dup, "Principal or policy already exists"),
    (ServerCode::RpcError, "Communication failure with server"),
    (
        ServerCode::NoSrv,
        "No administration server found for realm",
    ),
    (
        ServerCode::BadHistKey,
        "Password history entry (kadmin/history) contains unsupported key type",
    ),
    (ServerCode::NotInit, "Connection to server not initialized"),
    (ServerCode::UnkPrinc, "Principal does not exist"),
    (ServerCode::UnkPolicy, "Policy does not exist"),
    (ServerCode::BadMask, "Invalid field mask for operation"),
    (ServerCode::BadClass, "Invalid number of character classes"),
    (ServerCode::BadLength, "Invalid password length"),
    (ServerCode::BadPolicy, "Illegal policy name"),
    (ServerCode::BadPrincipal, "Illegal principal name"),
    (ServerCode::BadAuxAttr, "Invalid auxiliary attributes"),
    (ServerCode::BadHistory, "Invalid password history count"),
    (
        ServerCode::BadMinPassLife,
        "Password minimum life is greater than password maximum life",
    ),
    (ServerCode::PassQTooshort, "Password is too short"),
    (
        ServerCode::PassQClass,
        "Password does not contain enough character classes",
    ),
    (
        ServerCode::PassQDict,
        "Password is in the password dictionary",
    ),
    (ServerCode::PassReuse, "Cannot reuse password"),
    (
        ServerCode::PassToosoon,
        "Current password's minimum life has not expired",
    ),
    (ServerCode::PolicyRef, "Policy is in use"),
    (ServerCode::Init, "Connection to server already initialized"),
    (ServerCode::BadPassword, "Incorrect password"),
    (
        ServerCode::ProtectPrincipal,
        "Cannot change protected principal",
    ),
    (
        ServerCode::BadServerHandle,
        "Programmer error!  Bad Admin server handle",
    ),
    (
        ServerCode::BadStructVersion,
        "Programmer error!  Bad API structure version",
    ),
    (
        ServerCode::OldStructVersion,
        "API structure version specified by application is no longer supported (to fix, recompile application against current KADM5 API header files and libraries)",
    ),
    (
        ServerCode::NewStructVersion,
        "API structure version specified by application is unknown to libraries (to fix, obtain current KADM5 API header files and libraries and recompile application)",
    ),
    (
        ServerCode::BadApiVersion,
        "Programmer error!  Bad API version",
    ),
    (
        ServerCode::OldLibApiVersion,
        "API version specified by application is no longer supported by libraries (to fix, update application to adhere to current API version and recompile)",
    ),
    (
        ServerCode::OldServerApiVersion,
        "API version specified by application is no longer supported by server (to fix, update application to adhere to current API version and recompile)",
    ),
    (
        ServerCode::NewLibApiVersion,
        "API version specified by application is unknown to libraries (to fix, obtain current KADM5 API header files and libraries and recompile application)",
    ),
    (
        ServerCode::NewServerApiVersion,
        "API version specified by application is unknown to server (to fix, obtain and install newest KADM5 Admin Server)",
    ),
    (
        ServerCode::SecurePrincMissing,
        "Database error! Required KADM5 principal missing",
    ),
    (
        ServerCode::NoRenameSalt,
        "The salt type of the specified principal does not support renaming",
    ),
    (
        ServerCode::BadClientParams,
        "Illegal configuration parameter for remote KADM5 client",
    ),
    (
        ServerCode::BadServerParams,
        "Illegal configuration parameter for local KADM5 client",
    ),
    (
        ServerCode::AuthList,
        "Operation requires ``list'' privilege",
    ),
    (
        ServerCode::AuthChangepw,
        "Operation requires ``change-password'' privilege",
    ),
    (ServerCode::GssError, "GSS-API (or Kerberos) error"),
    (
        ServerCode::BadTlType,
        "Programmer error!  Illegal tagged data list type",
    ),
    (
        ServerCode::MissingConfParams,
        "Required parameters in kdc.conf missing",
    ),
    (ServerCode::BadServerName, "Bad krb5 admin server hostname"),
    (
        ServerCode::AuthSetkey,
        "Operation requires ``set-key'' privilege",
    ),
    (
        ServerCode::SetkeyDupEnctypes,
        "Multiple values for single or folded enctype",
    ),
    (
        ServerCode::Setv4keyInvalEnctype,
        "Invalid enctype for setv4key",
    ),
    (
        ServerCode::Setkey3EtypeMismatch,
        "Mismatched enctypes for setkey3",
    ),
    (
        ServerCode::MissingKrb5ConfParams,
        "Missing parameters in krb5.conf required for kadmin client",
    ),
    (ServerCode::XdrFailure, "XDR encoding error"),
    (
        ServerCode::CantResolve,
        "Cannot resolve network address for admin server in requested realm",
    ),
    (
        ServerCode::PassQGeneric,
        "Unspecified password quality failure",
    ),
    (ServerCode::BadKeysalts, "Invalid key/salt tuples"),
    (
        ServerCode::SetkeyBadKvno,
        "Invalid multiple or duplicate kvnos in setkey operation",
    ),
    (
        ServerCode::AuthExtract,
        "Operation requires ``extract-keys'' privilege",
    ),
    (ServerCode::ProtectKeys, "Principal keys are locked down"),
    (ServerCode::AuthInitial, "Operation requires initial ticket"),
    (
        ServerCode::AliasRealm,
        "Alias target must be within the same realm",
    ),
];

impl ServerCode {
    /// The refusal a `kadm5_ret_t` code names.
    #[inline]
    #[must_use]
    pub fn from_wire(code: u32) -> Self {
        code.checked_sub(ERROR_TABLE_BASE)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| SERVER_CODES.get(offset))
            .map_or(Self::Other(code), |(kind, _)| *kind)
    }

    /// MIT's message for the code (`error_message`), `None` for [`Self::Other`].
    #[inline]
    #[must_use]
    pub fn description(self) -> Option<&'static str> {
        SERVER_CODES
            .iter()
            .find_map(|(kind, text)| (*kind == self).then_some(*text))
    }
}

impl fmt::Display for ServerCode {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(code) => write!(f, "unknown kadm5 error {code}"),
            known => f.write_str(known.description().unwrap_or_default()),
        }
    }
}
