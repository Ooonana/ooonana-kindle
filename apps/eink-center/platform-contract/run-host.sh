#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
javac --release 8 -d "$tmp" src/org/ooonana/platform/epdc/wire/BrokerWire.java tests/BrokerWireTest.java
java -cp "$tmp" org.ooonana.platform.epdc.wire.BrokerWireTest
