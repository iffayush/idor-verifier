# Lab test protocol

The lab runs known-vulnerable open-source apps on this machine only, to confirm that published
access control bugs reproduce on the vulnerable version and disappear on the fixed one.

## Safety

- Publish container ports on `127.0.0.1` only. Never `0.0.0.0`, never a bare `-p 5000:5000`.
- Run every app in a container. Do not install or run app code directly on Windows.
- Do not mount anything from Windows into a container except the app's own folder in `targets/`, read-only.
- Send test requests only to the containers created for the lab.
- Use made-up users and data. No real accounts, emails or passwords.
- Do not change the source in `targets/`. If an app needs a patch to start, apply it in the
  container build and record it.

## What counts as evidence

A status code alone is not proof. Read the object back as its owner, or from the app's own
database, before and after the attack.

Each version gets three checks:

1. **Owner control**: the rightful owner can do the action on their own object. This shows the
   app works and that a refusal later on means something.
2. **Attack**: a second, separate user tries the same action on the first user's object.
3. **State check**: what actually happened to the first user's object.

## Verdicts

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | Owner control worked and the second user's action took effect |
| `BLOCKED` | Owner control worked and the second user's action had no effect |
| `INCONCLUSIVE` | The app did not run, or the owner control failed. Never report this as `BLOCKED` |

A bug is **reproduced** only when the vulnerable version is `VULNERABLE` and the fixed version is
`BLOCKED`, using the same test on both.
