# Security policy

Moat's job is to contain an agent that is assumed to be hostile. A way around that containment is a vulnerability,
and we want to hear about it before it is public.

## Status

The countermeasures in the [threat model](docs/threat-model.md) are implemented, and a
[red-team suite](docs/red-team.md) attacks them from inside of the VM. Nobody outside of the project has audited them.

Moat is in early development. Fixes go into a new version, and only the newest one gets them
([docs/release.md](docs/release.md)). Reports about `main` are welcome as well.

## What counts as a vulnerability

Anything that lets code inside the VM do what the [threat model](docs/threat-model.md) says it cannot, for example:

- reach a network destination the policy does not allow, including through DNS, domain fronting or an address in a
  private range;
- send data out through an allowed destination in a way its preset is meant to block (publish under `npm`, push
  under `github-read`);
- read a real credential, or use one for a host it is not registered for;
- read or change files on the host, or make the host run something from the workspace;
- break out of the VM, or get around the resource limits of a session;
- make the host open a connection to the outside that does not appear in the session log.

What the threat model lists under [Limits](docs/threat-model.md#limits) is known and not a vulnerability. If you
think one of those limits is wider than described, tell us.

## Reporting

Report privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**.
Please do not open a public issue or pull request for it.

Include what you can: the version or commit, the host system, the policy in use, and the steps or a script that show
the problem.

We confirm that we got the report, keep you informed while we work on it, and agree on a date for publishing with
you. If you want, we name you in the advisory.
