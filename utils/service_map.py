"""
Maps common TCP/UDP port numbers to NSL-KDD-style service names.
NSL-KDD's 'service' column uses labels like 'http', 'ftp', 'telnet', 'private', etc.
Any port we don't recognize maps to 'other', which the model has also seen
during training (since one-hot encoding handles unseen/rare categories as
all-zero columns).
"""

PORT_SERVICE_MAP = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    37: "time", 42: "name", 43: "whois", 53: "domain", 70: "gopher",
    79: "finger", 80: "http", 88: "kerberos", 109: "pop_2", 110: "pop_3",
    111: "sunrpc", 113: "auth", 119: "nntp", 123: "ntp_u", 137: "netbios_ns",
    138: "netbios_dgm", 139: "netbios_ssn", 143: "imap4", 161: "snmp",
    162: "snmptrap", 179: "bgp", 194: "irc", 220: "imap3", 389: "ldap",
    443: "http_443", 445: "microsoft-ds", 512: "exec", 513: "login",
    514: "shell", 515: "printer", 517: "talk", 518: "ntalk", 540: "uucp",
    543: "klogin", 544: "kshell", 587: "smtp", 631: "ipp", 873: "rsync",
    993: "imap4", 995: "pop_3", 1080: "socks", 1433: "sql_net",
    1521: "sql_net", 1723: "pptp", 3306: "sql_net", 3389: "ssh",
    5900: "remote_job", 6000: "X11", 6667: "irc", 8080: "http_8080",
}


def get_service_name(port: int) -> str:
    """Return the NSL-KDD-style service name for a given destination port."""
    if port is None:
        return "other"
    return PORT_SERVICE_MAP.get(port, "private" if port >= 1024 else "other")
