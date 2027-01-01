# cluelesshd security model

The cluelesshd security model is based around privilege separation and sandboxing to simplify the audit surface.
The main daemon is intended to run be run as root, which is necessary since it needs to be able to change to arbitrary users [^root].

To avoid a lot of code running as root, the root process is kept simple. Whenever a new connection is made, a new process is created to handle the SSH protocol.
This process is sandboxed [^sandbox] and treated as *untrusted*.

It can communicate with the root process via a Unix socket RPC. This is used to complete the key exchange, verify the users signature, and then actually spawn the shell.
By keeping the RPC surface simple (instead of the complex state machines of SSH), it can be ensured that only properly authenticated and authorized users can execute commands.

Connection traffic keys are managed inside the connection child process, since those only affect that connection. Private host key material is never accessible to the child process, it can only request a signature of the session ID during the key exchange process.

Operations that access user-controlled data (like reading `authorized_keys` of a user) is done in a subprocess running as that user with timeouts and limits to ensure that users can't confuse cluelesshd with weird files while being permissive around things like symlinks.

[^root]: It's not technically necessary to run as root all the times, instead it could use seteuid and similar to only temporarily make itself root, to reduce the risk of accidental exposure/confused deputee style attacks.
[^sandbox]: This sandboxing is orchestrated using Bubblewrap. The information including TCP FDs is passed to the child process via another Unix socket whose FD is passed down to the child. Nothing ever touches the file system.
