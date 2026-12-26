# Root file systems from OCI images

`moatvm-rootfs` turns an OCI image into the ext4 file system a microVM boots from. The image is a normal container
image, so an image of your own is a Dockerfile.

```rust
let store = Store::open(StoreConfig::new("/var/lib/moat/images", "/usr/lib/moat/moat-init"))?;
let image = store.get(&"docker.io/library/debian:13".parse()?)?;   // converted once, then cached
image.clone_to("/var/lib/moat/work/session.ext4")?;                 // this session's own copy
// image.config: entrypoint, command, environment, user, for the init process
```

## Where images come from

- **A registry**, over HTTPS and without credentials: `debian:13`, `ghcr.io/owner/image@sha256:…`. Names mean the
  same as in Docker.
- **An OCI layout**, a directory: `oci:/path/to/layout`. This is how an image built on the same machine gets here
  without a registry: `docker buildx build --output type=oci,tar=false,dest=layout .`

Private registries are not supported yet: that needs credentials, and those need the design of the
[secrets](concept.md#secrets) first.

## From image to file system

1. **Resolve** the reference to the digest of an image manifest for `linux/amd64`. With a digest in the reference and
   the image in the cache, no request is made.
2. **Download** the configuration and the layers to a temporary directory. Every blob is checked against its digest
   and its size before anything reads it.
3. **Flatten** the layers in memory, headers only: later layers replace earlier ones, `.wh.` entries delete, and
   directories are looked up through the symlinks *inside the image*, never on the host.
4. **Add** the init process as `/sbin/moat-init`, the working directory, and the mount points `/dev`, `/proc`, `/sys`,
   `/run` and `/tmp`.
5. **Extract** into a staging directory. Every directory is made by this step, and files are opened with
   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, so a crafted layer cannot write outside.
6. **`mkfs.ext4 -d`** makes the file system from the staging directory, in a sparse file.
7. **Publish** it with a rename, after everything has reached the disk, so the cache never holds half an image, also
   after a power failure. An image in the cache that is damaged anyway is made again.

An image is something the user chose, but its content is still not trusted on the host. Nothing in it is ever run or
mounted there, and a small layer cannot take much of the host:

| What | Limit |
|---|---|
| Unpacked size of all layers | 64 GiB |
| Entries | 4 million |
| Paths, symlink targets and extended attributes together | 256 MiB, and 4 KiB per path after following symlinks |
| Extension headers (PAX, GNU long names) | 1 MiB each |
| Manifest and configuration | a few MiB |
| Silence of a registry in the middle of an answer | 30 seconds |

**Sparse files are refused.** Their header gives any size for a few bytes of archive, and the tools that build images do
not write them. The headers are read by a small reader of our own on top of the `tar` crate's header type, because the
crate's reader has no limits for extension headers and splits PAX records at line breaks, which file capabilities can
contain.

The cache key covers the image digest, the init binary, the free space and a format version. A new init gives new
file systems; the old ones stay until somebody deletes them (there is no clean-up yet).

## Copies and size

Every session gets its own copy, which it may change and which is gone with it. On Btrfs and XFS the copy is a reflink
and costs nothing; elsewhere only the parts that hold data are copied.

The file system has the image's files plus free space for the agent, 10 GiB by default. The file is sparse: free
space costs disk on the host only once the guest writes it, and the guest can never use more than that.

The file system has no journal. It lives as long as the session, and after a crash nobody needs it.

**Never mount a file system on the host that a guest has written to.** A crafted ext4 image is an attack on the host's
kernel. What comes out of a VM comes out over vsock.

## Requirements

Linux, root (owners and device nodes) and `mkfs.ext4` from e2fsprogs 1.43 or newer. While an image is converted it
takes about three times its unpacked size in the store's directory.
