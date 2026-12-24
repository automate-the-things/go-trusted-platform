APPNAME   ?= trusted-platform
PLATFORMD ?= platformd
VOLUME    ?= ./trusted-data

# APT_PROXY: the apt cache the image's apt-get goes through, passed only when
# set (the top-level Makefile's APT_PROXY, #2859), and only as the BuildKit
# secret aptproxy read from the exported variable: a build argument would be
# recorded in image history and build metadata (#2953). This Makefile also
# runs alone, so it defines its own comma and exports APT_PROXY itself.
comma := ,
export APT_PROXY
APT_PROXY_SECRET = $(if $(APT_PROXY),--secret id=aptproxy$(comma)env=APT_PROXY)

default: clean volume binaries build-debian build-alpine

.PHONY: volume
volume:
	mkdir -p $(VOLUME)/etc $(VOLUME)/log $(VOLUME)/data

.PHONY: binaries
binaries:
	# x86_64
	CONTAINER=$$(docker create $(APPNAME)-builder-alpine:amd64); \
		docker cp $$CONTAINER:/builder/go-trusted-platform/$(PLATFORMD)-static $(PLATFORMD); \
		docker cp $$CONTAINER:/builder/go-trusted-platform/$(PLATFORMD)-debug-static $(PLATFORMD)-debug
	# ARM64
	CONTAINER=$$(docker create $(APPNAME)-builder-alpine:arm64); \
		docker cp $$CONTAINER:/builder/go-trusted-platform/$(PLATFORMD)-static $(PLATFORMD); \
		docker cp $$CONTAINER:/builder/go-trusted-platform/$(PLATFORMD)-debug-static $(PLATFORMD)-debug

.PHONY: build-debian
build-debian:
	DOCKER_BUILDKIT=1 docker build --load \
		--platform=linux/amd64 \
		--build-arg PLATFORMD=$(PLATFORMD) \
		$(APT_PROXY_SECRET) \
		-t $(APPNAME)-debian:amd64 \
		-f Dockerfile-debian .
	DOCKER_BUILDKIT=1 docker build --load \
		--platform=linux/arm64 \
		--build-arg PLATFORMD=$(PLATFORMD) \
		$(APT_PROXY_SECRET) \
		-t $(APPNAME)-debian:arm64 \
		-f Dockerfile-debian .

.PHONY: build-alpine
build-alpine:
	docker build --load \
		--platform=linux/amd64 \
		--build-arg PLATFORMD=$(PLATFORMD) \
		-t $(APPNAME)-alpine:amd64 \
		-f Dockerfile-alpine .
	docker build --load \
		--platform=linux/arm64 \
		--build-arg PLATFORMD=$(PLATFORMD) \
		-t $(APPNAME)-alpine:arm64 \
		-f Dockerfile-alpine .

.PHONY: clean
clean:
	rm -rf $(VOLUME) $(PLATFORMD) $(PLATFORMD)-debug
