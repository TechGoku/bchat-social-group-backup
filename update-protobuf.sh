#!/bin/bash

set -e

if ! [ -e "bsgs/__init__.py" ]; then
    echo "Error: must run this from the bchat_social_group root directory" >&2
    exit 1
fi

# The generated code must come from a protoc matching the minimum protobuf runtime in
# requirements.txt (protoc 33.x == protobuf 6.33).  Without a system protoc, use grpcio-tools:
#     pip install grpcio-tools==1.81.2
#     PROTOC="python -m grpc_tools.protoc" ./update-protobuf.sh
protoc=${PROTOC:-protoc}

protos=(session.proto)

tmp=$(mktemp -d protobuf.XXXXXXXX)
cd $tmp
mkdir bsgs
for proto in "${protos[@]}"; do
    ln -s "../../bsgs/static/$proto" "bsgs/$proto"
done

$protoc -I . --python_out . bsgs/*.proto

for proto in "${protos[@]}"; do
    pb2_py="${proto/-/_}"
    pb2_py="bsgs/${pb2_py/.proto/}_pb2.py"
    if cmp -s $pb2_py ../$pb2_py; then
        rm -f $pb2_py
        echo "$pb2_py unchanged"
    else
        mv -f $pb2_py ../bsgs/
        echo "$pb2_py updated"
    fi
    rm bsgs/$proto
done

rmdir bsgs
cd ..
rmdir $tmp
