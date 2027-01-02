# Guest firmware builder for the confidential node (docs/confidential-node/).
#
# Builds edk2 at a pinned commit with the platform description in platform/. One
# build per input set; the cache key in output/manifest.json records which inputs
# produced the output, computed exactly as pkg/diskimage/guestfirmware does.
#
#   make build

# edk2-stable202511, and the two submodules of it this platform compiles.
EDK2_COMMIT    ?= 46548b1adac82211d8d11da12dd914f41e7aa775
EDK2_SHA256    ?= 6e72019ddb0b8f716648db43186ef7beccae3a07743264c1b5e583bec82b4bc9
OPENSSL_COMMIT ?= aea7aaf2abb04789f5868cbabec406ea43aa84bf
OPENSSL_SHA256 ?= 0db2c5888e78b3ee10df5991c9bd049a2ca0eb693b3c44a05f3078a90add349a
BROTLI_COMMIT  ?= e230f474b87134e8c6c85b630084c612057f253e
BROTLI_SHA256  ?= a9ba3940267de5dd73581a47c2e81b3eb1e1df6a704138c599020d66f3677a92

OUTPUT_DIR   ?= $(CURDIR)/output
# The source archive cache is a named docker volume, not a host path: the
# daemon owns it, so it works when the build runs in a CI job container.
CACHE_VOLUME ?= trusted-platform-guest-firmware-src
DOCKER       ?= docker
RUN_BUILDER  ?= ../run-builder.sh
DOCKER_IMAGE ?= trusted-platform-guest-firmware-builder:$(EDK2_COMMIT)

CONFIG_INPUTS := platform/GuestSev.dsc platform/GuestSev.fdf \
	platform/UkiLoadImageLib/UkiLoadImageLib.inf platform/UkiLoadImageLib/UkiLoadImageLib.c \
	build-guest-firmware.sh Dockerfile

.PHONY: all build rebuild up-to-date image cache-key verify clean

all: build

# GUEST_FIRMWARE_CACHE_KEY: "guest-firmware", then "<name> <commit> <sha256>" of
# each source, then the sha256 of each input, one per line, all fed to sha256:
# the form pkg/diskimage/guestfirmware.CacheKey computes (a unit test pins them).
GUEST_FIRMWARE_CACHE_KEY = $(shell { printf 'guest-firmware\n'; printf '%s %s %s\n' edk2 '$(EDK2_COMMIT)' '$(EDK2_SHA256)' openssl '$(OPENSSL_COMMIT)' '$(OPENSSL_SHA256)' brotli '$(BROTLI_COMMIT)' '$(BROTLI_SHA256)'; for f in $(CONFIG_INPUTS); do sha256sum "$$f" 2>/dev/null | cut -d' ' -f1; done; } | sha256sum | cut -d' ' -f1)

cache-key:
	@echo $(GUEST_FIRMWARE_CACHE_KEY)

image:
	$(DOCKER) build -t $(DOCKER_IMAGE) .

# up-to-date succeeds when OUTPUT_DIR already holds a build of these inputs: the
# manifest's cache_key is GUEST_FIRMWARE_CACHE_KEY and the firmware matches its
# SHA256SUMS.
up-to-date:
	@test -f $(OUTPUT_DIR)/manifest.json
	@grep -Eq '"cache_key"[[:space:]]*:[[:space:]]*"$(GUEST_FIRMWARE_CACHE_KEY)"' $(OUTPUT_DIR)/manifest.json
	@test -f $(OUTPUT_DIR)/GUEST_SEV.fd
	@cd $(OUTPUT_DIR) && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1

# build skips the builder (no image build, no compile) when the output is up to
# date, e.g. restored from a CI cache; otherwise it runs rebuild.
build:
	@if $(MAKE) --no-print-directory -s up-to-date >/dev/null 2>&1; then \
		echo "Guest firmware up to date in $(OUTPUT_DIR) (cache key $(GUEST_FIRMWARE_CACHE_KEY)): nothing to build"; \
	else \
		$(MAKE) --no-print-directory rebuild; \
	fi

# rebuild always builds the image and runs the builder.
rebuild: image
	DOCKER=$(DOCKER) $(RUN_BUILDER) -o /output:$(abspath $(OUTPUT_DIR)) -- \
		-v $(CACHE_VOLUME):/build/src \
		-e EDK2_COMMIT=$(EDK2_COMMIT) \
		-e EDK2_SHA256=$(EDK2_SHA256) \
		-e OPENSSL_COMMIT=$(OPENSSL_COMMIT) \
		-e OPENSSL_SHA256=$(OPENSSL_SHA256) \
		-e BROTLI_COMMIT=$(BROTLI_COMMIT) \
		-e BROTLI_SHA256=$(BROTLI_SHA256) \
		-e GUEST_FIRMWARE_CACHE_KEY=$(GUEST_FIRMWARE_CACHE_KEY) \
		$(DOCKER_IMAGE)
	@echo "Build complete: $(OUTPUT_DIR)/GUEST_SEV.fd"

verify:
	@cd $(OUTPUT_DIR) && sha256sum -c SHA256SUMS

clean:
	rm -f $(OUTPUT_DIR)/GUEST_SEV.fd $(OUTPUT_DIR)/SHA256SUMS $(OUTPUT_DIR)/manifest.json
