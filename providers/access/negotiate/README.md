# coqui-access-negotiate

Kerberos and SPNEGO sign-in for the HTTP `Negotiate` scheme. A browser or tool on a domain-joined
machine sends a token made for this service; the provider accepts it through the operating
system (SSPI on Windows, GSSAPI on Unix) and answers who the client is. It offers the
`coqui_negotiator` kind, and the `coqui_authenticator` kind only to say what it takes
(`negotiate`).

Settings are described field by field (`NegotiateConfig`), so a host compares them against the
profile a person chose. The provider refuses no value of them.
