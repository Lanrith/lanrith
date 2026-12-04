#!/bin/sh
set -eu
test "$(go env GOVERSION)" = "$LANRITH_GO_VERSION"
python3 /work/go-download.py all
go mod verify
go test ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=true \
    -ldflags "-X github.com/prometheus/common/version.Version=$LANRITH_PACKAGE_VERSION" \
    -o /work/chrony_exporter .
python3 /work/collect_notices.py go --output /work/exporter-notices.txt
