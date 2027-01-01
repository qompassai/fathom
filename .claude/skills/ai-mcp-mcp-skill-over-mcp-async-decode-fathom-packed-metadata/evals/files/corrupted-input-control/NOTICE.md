# Starter fixture

Control of record: flip one byte in image record 0's assembly-index dword (file offset 12 when the image table sits at startup offset 0) in a COPY of the startup file. Expected: image_assembly_identity refusal, nothing written.
