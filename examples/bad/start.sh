#!/bin/sh
set -e
./migrate.sh
node server.js
