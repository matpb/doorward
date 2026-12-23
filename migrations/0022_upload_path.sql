-- Where a server takes file uploads; empty means uploads are off (statement 106).
ALTER TABLE servers ADD COLUMN upload_path TEXT NOT NULL DEFAULT '';
