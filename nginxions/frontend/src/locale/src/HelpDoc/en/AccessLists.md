## What is an Access List?

Access Lists provide a blacklist or whitelist of specific client IP addresses along with authentication for the Proxy Hosts via Basic HTTP Authentication.

You can configure multiple client rules, usernames and passwords for a single Access List and then apply that to one or more _Proxy Hosts_.

This is most useful for forwarded web services that do not have authentication mechanisms built in or when you want to protect from unknown clients.

## Domains and external lists

Enter a domain such as `office.example.org` or a public URL such as `https://example.org/ips.txt` in the rule address field. Domains use all DNS IPv4 and IPv6 addresses. List one IP or CIDR per line. Blank lines and comments after `#` are ignored. Each address inherits the action and position of its rule.

Add up to 16 dynamic rules. Use trusted sources without passwords or tokens. HTTPS on port 443 is supported without redirects, up to 1 MiB and 10,000 addresses per file. Sources are checked on save and every 15 minutes. A failed refresh or empty list keeps the previous addresses. Open the saved list and expand the addresses under the rule to review them.
