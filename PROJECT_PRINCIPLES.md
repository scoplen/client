# Scoplen client principles

Scoplen is a Plystra project.

- **Local access first.** A local SSH connection works independently of an account or sync service.
- **Explicit trust.** Review each new or changed host key before sending credentials.
- **Control over data.** Choose which Local items to copy to an account. Review credentials and host trust separately.
- **One inventory.** The desktop and `sssh` use the same saved hosts and logins.
- **Accessible controls.** Support keyboard navigation, screen readers, increased contrast and reduced motion.

See [client architecture](docs/architecture.md) for the security boundaries and [security policy](SECURITY.md) for private reporting.
