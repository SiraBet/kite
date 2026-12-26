"""
Optional LDAP/Active Directory authentication — "search +
bind": first searches ldap_user_base_dn for an entry matching
ldap_user_filter (using a service account bind, or anonymously if
ldap_bind_dn is blank), then attempts a second bind as that entry's own
DN with the password the caller supplied. Only that second bind's
success/failure is what determines login — the search account never
needs to know or validate the user's password, and nothing from the
directory is trusted merely because an entry was found by the search.

Roles come from one of two places. With no ldap_group_roles, a user is
provisioned once, on first sign-in, at ldap_default_role, and an admin
adjusts it from Settings -> Users like any other role change. With
ldap_group_roles, the directory decides: each sign-in reads the groups
on the user's entry (ldap_group_attribute, memberOf by default: direct
membership, as Active Directory and OpenLDAP's memberof overlay keep it),
gives the highest role any of them maps to, and refuses a user in none of
them. Leaving the group is then how someone loses access, at their next
sign-in, instead of an admin having to remember to demote them.

The connection is always authenticated and encrypted unless an admin
turns that off: every password typed at the sign-in page travels over it,
and whoever can answer in the directory's place decides who gets in.
ldap3 on its own checks no certificate, and speaks plain LDAP to an
ldap:// address. So here an ldaps:// server must present a certificate
valid for its name, and an ldap:// server is upgraded with StartTLS, held
to the same check, before anything is sent. See _transport.
"""
import ssl
from typing import List, Optional

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from .auth import ROLE_RANK
from .settings_store import get_setting, get_secret

_CONNECT_TIMEOUT = 5
_RECEIVE_TIMEOUT = 5


def ldap_config(db) -> dict:
    return {
        "enabled": get_setting(db, "ldap_enabled") == "true",
        "server_uri": get_setting(db, "ldap_server_uri"),
        "bind_dn": get_setting(db, "ldap_bind_dn"),
        "bind_password": get_secret(db, "ldap_bind_password"),
        "user_base_dn": get_setting(db, "ldap_user_base_dn"),
        "user_filter": get_setting(db, "ldap_user_filter") or "(uid={username})",
        "default_role": get_setting(db, "ldap_default_role") or "operator",
        # Blank means on for both, like the other "safe unless switched off" settings.
        "verify_cert": get_setting(db, "ldap_verify_cert") != "false",
        "starttls": get_setting(db, "ldap_starttls") != "false",
        "ca_cert_file": get_setting(db, "ldap_ca_cert_file"),
        "group_roles": get_setting(db, "ldap_group_roles") or "",
        "group_attribute": get_setting(db, "ldap_group_attribute") or "memberOf",
    }


def parse_group_roles(text: str) -> List[tuple]:
    """
    ldap_group_roles as [(role, normalised group DN)], one "role: DN" per
    line, blank lines and lines starting with # ignored. Raises ValueError
    naming the first bad line, so the settings endpoint can refuse it
    rather than store a mapping that quietly matches nothing.
    """
    out = []
    for n, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        role, sep, dn = line.partition(":")
        role, dn = role.strip().lower(), dn.strip()
        if not sep or role not in ROLE_RANK or "=" not in dn:
            raise ValueError(f"line {n}: expected 'role: group DN' with a role of {', '.join(ROLE_RANK)}")
        out.append((role, normalise_dn(dn)))
    return out


def normalise_dn(dn: str) -> str:
    """
    A DN in one spelling: directories compare DNs without regard to case
    or to spaces around ',' and '=', so the mapping must too, or a group
    typed as "CN=Kite Admins, OU=Groups" would never match the
    "cn=Kite Admins,ou=Groups" the directory returns.
    """
    parts = []
    for rdn in dn.split(","):
        attr, _, value = rdn.partition("=")
        parts.append(f"{attr.strip()}={value.strip()}")
    return ",".join(parts).lower()


def role_for_groups(mapping: List[tuple], groups: List[str]) -> Optional[str]:
    """The highest role any of the user's groups maps to, or None if none do."""
    mine = {normalise_dn(g) for g in groups}
    roles = [role for role, dn in mapping if dn in mine]
    return max(roles, key=lambda r: ROLE_RANK[r]) if roles else None


def _transport(cfg: dict):
    """
    (server, auto_bind) for the configured directory.

    The certificate is checked against ldap_ca_cert_file (a PEM file on the
    controller, for a directory with a private CA) or else the system's
    CAs, and against the host name in the address. ldap_verify_cert =
    "false" drops the check and keeps the encryption; ldap_starttls =
    "false" allows an ldap:// address to stay in clear text. Both are for a
    lab, and both are an admin's explicit choice.
    """
    tls = ldap3.Tls(
        validate=ssl.CERT_REQUIRED if cfg["verify_cert"] else ssl.CERT_NONE,
        ca_certs_file=cfg["ca_cert_file"] or None,
    )
    server = ldap3.Server(cfg["server_uri"], connect_timeout=_CONNECT_TIMEOUT, tls=tls)
    if server.ssl or not cfg["starttls"]:
        return server, True
    return server, ldap3.AUTO_BIND_TLS_BEFORE_BIND


def authenticate(db, username: str, password: str) -> bool:
    """True if username/password bind successfully against the configured directory."""
    return directory_sign_in(db, username, password) is not None


def directory_sign_in(db, username: str, password: str) -> Optional[List[str]]:
    """
    The user's group DNs (possibly none) if username/password bind
    successfully against the configured directory, else None. Never
    raises outward — any misconfiguration or connection problem is
    treated as "this login attempt failed" and reported to the caller the
    same as a wrong local password, so the client never learns whether a
    username exists, whether LDAP is even reachable, etc.

    Groups are read only when ldap_group_roles is set, and are used only
    after the user's own bind has succeeded.
    """
    cfg = ldap_config(db)
    if not cfg["enabled"] or not cfg["server_uri"] or not cfg["user_base_dn"]:
        return None
    # ldap3 treats an empty password on a simple bind as an *anonymous*
    # bind, which most directories happily accept — that must never be
    # mistaken for "the password matched."
    if not password:
        return None
    group_attr = cfg["group_attribute"] if cfg["group_roles"].strip() else None

    try:
        server, auto_bind = _transport(cfg)
        search_conn = ldap3.Connection(
            server, user=(cfg["bind_dn"] or None), password=(cfg["bind_password"] or None),
            auto_bind=auto_bind, receive_timeout=_RECEIVE_TIMEOUT,
        )
        try:
            safe_username = escape_filter_chars(username)
            search_filter = cfg["user_filter"].format(username=safe_username)
            search_conn.search(cfg["user_base_dn"], search_filter, attributes=[group_attr] if group_attr else [])
            if len(search_conn.entries) != 1:
                return None  # not found, or ambiguous (matched more than one entry) — refuse either way
            entry = search_conn.entries[0]
            user_dn = entry.entry_dn
            groups = _groups_of(entry, group_attr) if group_attr else []
        finally:
            search_conn.unbind()

        user_conn = ldap3.Connection(server, user=user_dn, password=password,
                                      auto_bind=auto_bind, receive_timeout=_RECEIVE_TIMEOUT)
        user_conn.unbind()
        return groups
    except LDAPException:
        return None
    except (KeyError, ValueError):
        return None  # a malformed ldap_user_filter (missing/bad '{username}' placeholder) — treat as a failed login, not a 500


def _groups_of(entry, attribute: str) -> List[str]:
    """The DNs in one multi-valued attribute of a search result entry, as text."""
    values = (getattr(entry, "entry_attributes_as_dict", None) or {}).get(attribute) or []
    if isinstance(values, (str, bytes)):
        values = [values]
    return [v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v) for v in values]
