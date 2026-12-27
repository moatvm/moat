# The sources of the Debian packages in the image `base`, which deploy/images/base-sources.sh has fetched. It is an image so
# that they are where `base` is, under the same tag. Nothing runs in it:
#
#   docker create --name sources ghcr.io/moatvm/base-sources:TAG sources && docker cp sources:/sources . && docker rm sources
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/moatvm/moat" \
      org.opencontainers.image.description="The sources of the Debian packages in ghcr.io/moatvm/base with the same tag"
COPY . /sources
