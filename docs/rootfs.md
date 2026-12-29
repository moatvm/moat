# Root file systems from OCI images

`moatvm-rootfs` turns an OCI image into the ext4 file system a microVM boots from. The image is a normal container
image, so an image of your own is a Dockerfile.

```rust
let lib = Path::new("/usr/lib/moat");
let store = Store::open(StoreConfig::new("/var/lib/moat/images", lib.join("moat-init"), lib.join("mke2fs")))?;
let image = store.get(&"docker.io/library/debian:13".parse()?)?;   // converted once, then cached
let file = image.open()?;                                            // for reading, passed on to moat-vmd
// image.config: entrypoint, command, environment, user, for the init process
```

## Where images come from

- **A registry**, over HTTPS and without credentials: `debian:13`, `ghcr.io/owner/image@sha256:…`. Names mean the
  same as in Docker.
- **An OCI layout**, a directory: `oci:path/to/layout`, or only the path if it begins with `/` or `.`. This is how an
  image built on the same machine gets here without a registry: `docker buildx build --output
  type=oci,tar=false,dest=layout .`

Private registries are not supported yet: that needs credentials, and those need the design of the
[secrets](concept.md#secrets) first.

## From image to file system

1. **Resolve** the reference to the digest of an image manifest for Linux and the processor of this machine (`amd64`
   or `arm64`). With a digest in the reference and the image in the cache, no request is made.
2. **Download** the configuration and the layers to a temporary directory. Every blob is checked against its digest
   and its size before anything reads it.
3. **Flatten** the layers in memory, headers only: later layers replace earlier ones, `.wh.` entries delete, and
   directories are looked up through the symlinks *inside the image*, never on the host.
4. **Add** the init process as `/sbin/moat-init`, the working directory, and the mount points `/dev`, `/proc`, `/sys`,
   `/run` and `/tmp`. In the same tree the store looks which of the programs that the caller has named are in the
   image's `PATH`, by the rules of `moat-init`. [`moat run`](setup.md#installing-the-agent) has to know before the VM
   starts whether the image has the agent.
5. **Pack** the result as one archive in which every path appears once, with the contents from the layers.
6. **`mke2fs -d -`** reads that archive from a pipe while it is written, and makes the file system in a sparse file.
7. **Publish** it with a rename, after everything has reached the disk, so the cache never holds half an image, also
   after a power failure. An image in the cache that is damaged anyway is made again.

**None of this needs root.** The owners, device nodes, setuid bits and file capabilities of an image are only bytes in
the archive and in the file system. No file of the image ever exists as a file of the host, so there is nothing a
crafted layer could write outside of, and no setuid program lies around in the cache.

An image is something the user chose, but its content is still not trusted on the host. Nothing in it is ever run or
mounted there, and a small layer cannot take much of the host:

| What | Limit |
|---|---|
| Unpacked size of all layers | 64 GiB |
| Entries | 4 million |
| Paths, symlink targets and extended attributes together | 256 MiB, and 4 KiB per path after following symlinks |
| Extension headers (PAX, GNU long names) | 1 MiB each |
| Manifest and configuration | a few MiB |
| File names | 255 bytes |
| Names of one file, subdirectories of one directory | 65,000, as in ext4 |
| Time to make the file system | 1 hour |
| Silence of a registry in the middle of an answer | 30 seconds |

What an image or a registry says also gets into error messages: names of files, strings in its JSON. They are escaped and
cut to 4 KiB when an error is shown, so that they cannot command the terminal or make up a line of Moat's.

The time limit is for directories with very many files, because mke2fs reads the whole directory for every file: 20,000
in one directory take 10 seconds, 80,000 take three minutes.

**Sparse files are refused.** Their header gives any size for a few bytes of archive, and the tools that build images do
not write them. The headers are read by a small reader of our own on top of the `tar` crate's header type, because the
crate's reader has no limits for extension headers and splits PAX records at line breaks, which file capabilities can
contain.

Of the extended attributes only file capabilities are kept, because mke2fs takes no others from an archive.
`/lost+found` has to be a directory if the image has it.

The cache key covers the image digest, the init binary, the programs that were looked for and a format version. A new
init gives new file systems. The old ones go when nobody has used them for a while, or with `moat images prune`:
[housekeeping.md](housekeeping.md). An `Image` keeps its file system from being removed as long as it exists.

## Use and size

No VM writes to this file system. All of a user's VMs read the same one, and what a VM writes goes to a
[disk of its own](vm.md#disks).

So the file system is as large as the image's files, plus 1 GiB, because the size is estimated before mke2fs knows how it
arranges them. The file is sparse, and that part takes no space on the host. There is no journal, as nothing is ever
written.

**Never mount a file system on the host that a guest has written to**, such as a VM's own disk. A crafted ext4 image is an attack on the host's
kernel. What comes out of a VM comes out over vsock.

## Requirements

Linux or macOS, and the `mke2fs` that Moat brings along. While an image is converted, the store's directory needs room
for its compressed layers and for the file system.

**Why an mke2fs of our own:** reading an archive needs e2fsprogs 1.47.1 with libarchive, and files over 2 GiB need
1.47.4. Many distributions have an older one. `make mke2fs` builds e2fsprogs and libarchive from source, both pinned
with checksums in [deploy/versions.env](../deploy/versions.env). It needs a C compiler and Git, takes about a minute,
and keeps the result in `~/.cache/moat/artifacts`. `make dist` puts it next to Firecracker. It has built-in settings
and does not read the host's `/etc/mke2fs.conf`, so every host makes the same file systems.

It gets [one patch](../deploy/mke2fs.patch) for two mistakes: a symlink whose target has 1024, 2048 or 3072 bytes made
it write one byte past a buffer, and on macOS a path of 1024 bytes or more made it crash.

mke2fs is under the GPL. Whoever passes on a build of Moat has to offer its source too, as for the guest kernel.

## How it is tested

`make test` builds mke2fs and converts small images as a normal user: layers over layers, long and odd names, device
nodes, capabilities, changed blobs. `debugfs` and `e2fsck`, built together with mke2fs, look at the results. The
archive is also read again by our own reader, on every system.