#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

# The tool images the CI builds with a layer cache (docs/CI.md), for docker buildx bake:
#
#   docker buildx bake -f docker/bake.hcl lint --load \
#     --set '*.args.BASE_IMAGE=<dependencies/lock.json base_images 26.04>'
#
# dev    openmcx-dev:0.7 (docker/Dockerfile.dev); for another Ubuntu release set UBUNTU, BASE_IMAGE and DEV_TAG
#        (openmcx-dev:0.7-ubuntu24.04), as tools/build-images --ubuntu does
# lint   openmcx-lint:0.3 (docker/Dockerfile.lint), on the dev target in place of the openmcx-dev:0.7 image
#
# BASE_IMAGE has no default here: the pinned digests are in dependencies/lock.json, which the workflow reads.

variable "UBUNTU" {
  default = "26.04"
}

variable "BASE_IMAGE" {
  default = ""
}

variable "DEV_TAG" {
  default = "openmcx-dev:0.7"
}

target "dev" {
  context    = "."
  dockerfile = "docker/Dockerfile.dev"
  args = {
    BASE_IMAGE = BASE_IMAGE
    UBUNTU     = UBUNTU
  }
  tags = [DEV_TAG]
}

target "lint" {
  context    = "."
  dockerfile = "docker/Dockerfile.lint"
  contexts = {
    "openmcx-dev:0.7" = "target:dev"
  }
  tags = ["openmcx-lint:0.3"]
}
