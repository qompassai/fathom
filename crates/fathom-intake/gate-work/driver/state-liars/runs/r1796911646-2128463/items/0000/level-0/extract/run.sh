#!/tools/bin/bash
set -u
/tools/bin/mkdir -p /out/quarantine
/tools/bin/7z x -y -o/out/quarantine -- /item.bin > /out/extract.log 2> /out/extract.err
echo $? > /out/extract.rc
cd /out/quarantine && /tools/bin/find . -type f -print0 | LC_ALL=C /tools/bin/sort -z | /tools/bin/xargs -0 -r /tools/bin/sha256sum > /out/members.sha256 2> /out/members.err
echo $? > /out/members.rc
