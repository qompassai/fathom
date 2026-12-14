#!/tools/bin/bash
set -u
/tools/bin/7z l -slt -- /item.bin > /out/listing.txt 2> /out/listing.err
echo $? > /out/listing.rc
