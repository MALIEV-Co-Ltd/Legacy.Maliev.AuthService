# Auth .NET 11 image qualification for #212

This diagnostic checks the original, unpublished Linux x64 image for [candidate #211](https://github.com/MALIEV-Co-Ltd/Legacy.Maliev.AuthService/pull/211) at `442071e34cc5c61f2006651dff7d59df04a74048`. Keep it separate from the service branch. Do not merge or retarget the proof.

The dedicated draft uses a read-only GitHub-hosted job with a fresh local Docker builder. It verifies the candidate and two public dependency trees. Only the candidate checkout is the Docker context. The unchanged recipe installs Git and selects its own immutable public checkouts. It uses SDK 11.0.101 and ASP.NET Core 11.0.1. No deployment environment, private inputs, registry login, cache publication, additional host tools or application overrides are required.

After the build, the probe starts the exact image ID using its own non-root user and entry point. The only mount is a private, read-only synthetic settings file made in volatile memory. The container has no external network or published ports. Only the process, installed libraries, .NET runtimes and anonymous loopback liveness response are checked. No identities, tokens, business requests, readiness checks or data operations are part of this proof. A failed probe or failed cleanup fails the job.

Run the offline tests with Python 3.12 or newer and the standard library from this directory.

```bash
python3 -B -W error -m unittest discover
python3 -B -O -W error -m unittest discover
```

For review, bind diagnostic.txt to the literal diagnostic head, tree, parent and workflow digest. Match build.json to the source, image and runtime receipt. Require the exact probe.json digest, the expected package inventory, both cleanup results, HTTP 200 and an exact liveness body match. The artifact omits credentials, settings, response bodies, diagnostic logs and image bytes. Success applies only to this candidate. Independently verify protected main after allowed integration.

The Linux runner must support POSIX ACLs on /dev/shm. The generated settings are readable only by the runner and the image user through the read-only file mount. Failure to apply those restrictions stops the attempt. Docker can omit empty Cmd and Volumes properties. The inspection accepts omitted or empty values and rejects any inherited command or volume.
