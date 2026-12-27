moat-web shows the running sessions of Moat in a browser on the same machine: https://github.com/moatvm/moat

It is optional. Put it into the directory where moat is, or into another one of your PATH, for example:

    sudo install -m 755 moat-web /usr/local/bin/

Then, as you and without sudo:

    moat web

It prints a link for the browser. It listens only at 127.0.0.1, and only until Ctrl-C. It has to be of the same version
as moat.

More about it: https://github.com/moatvm/moat/blob/main/docs/web.md

Moat is licensed under Apache-2.0 (LICENSE). The licenses of the crates in the program are in licenses/.
