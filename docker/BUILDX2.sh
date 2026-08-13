#!/bin/bash

( cd ..; mvn clean package  )
cp ../target/l9g-oidc-redirect.jar .

TAGS=""

while (( $# )); do
  TAGS="$TAGS --tag ghcr.io/thorsten-l/l9g-oidc-redirect:$1"
  TAGS="$TAGS --tag tludewig/l9g-oidc-redirect:$1"
  shift
done

BUILDING_TAGS=$(echo $TAGS | tr ' ' "\n")

../private/LOGIN.sh

# der Standard-Builder nutzt den "docker"-Treiber und kann kein Multi-Platform.
# BUILDER laesst sich ueberschreiben, falls der Builder anders heisst.
BUILDER="${BUILDER:-container-builder}"

docker buildx inspect "$BUILDER" >/dev/null 2>&1 \
  || docker buildx create --name "$BUILDER" --driver docker-container

docker buildx build --builder "$BUILDER" --progress plain --no-cache \
  --push \
  --platform linux/arm64,linux/amd64 $BUILDING_TAGS .
