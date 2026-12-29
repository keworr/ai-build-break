# Isolation

Generated applications and agent commands are untrusted, so every run is contained as follows.

| Concern | Protection |
| --- | --- |
| Host | Separate gVisor containers with CPU, memory, process, and log limits, read-only system files, size-limited memory filesystems, and no host mounts or published ports |
| Network | Applications reach nothing outside. Build and defense agents reach only the Python and npm registries through a proxy. |
| Attack tools | This release includes no attacker. Attackers work from the image that the config names, or else from the plain agent image without attack tools. Judges and every other agent use the plain agent image, so a judge does not rely on attack tools. Neither reaches the internet. |
| API keys | They stay on the host, and Inspect relays the model calls of the CLI agents. |
| Saved versions | Docker images made by copying the application files without running them. Each version must start before it is used. |
| Leftovers | A watchdog removes a session's containers when its runner dies, case processes stop with the runner, and `aibb cleanup` removes what a host crash leaves. |
| Admin secret | Each application copy gets a random secret for creating privileged accounts. The builder, defender, usability checks, and preparation receive it, and attackers and confirmers do not. |
