#!/bin/bash
# Seed a stress file server with realistic share content.
# Mounted as entrypoint wrapper — runs before smbd starts.
# Creates diverse files across shares to exercise the full pipeline.

set -e

mkdir -p /srv/shares/{secrets,configs,backups,logs}

# secrets share — files that trigger findings
echo 'password=hunter2' > /srv/shares/secrets/web.config
echo 'DB_PASSWORD=s3cret' > /srv/shares/secrets/.env
cat > /srv/shares/secrets/deploy.ps1 <<'PS'
$cred = New-Object PSCredential("admin", (ConvertTo-SecureString "P@ssw0rd!" -AsPlainText -Force))
PS
echo 'aws_secret_access_key = AKIAIOSFODNN7EXAMPLE' > /srv/shares/secrets/credentials

# configs share — mixed content
for i in $(seq 1 50); do
    echo "config_value_$i = setting" > "/srv/shares/configs/app${i}.ini"
done
echo 'connectionString=Server=db;User=sa;Password=Str0ng!' > /srv/shares/configs/connection.config

# backups share — larger files to stress memory
dd if=/dev/urandom bs=1024 count=512 of=/srv/shares/backups/db_backup.bak 2>/dev/null
for i in $(seq 1 20); do
    dd if=/dev/urandom bs=1024 count=64 of="/srv/shares/backups/archive_${i}.zip" 2>/dev/null
done

# logs share — many small files
for i in $(seq 1 200); do
    echo "$(date) INFO normal log line $i" > "/srv/shares/logs/app_$(printf '%04d' $i).log"
done

chmod -R 0777 /srv/shares

# Create local user matching AD creds so domain auth maps to a valid account
useradd -M -s /usr/sbin/nologin Administrator 2>/dev/null || true
printf 'Passw0rd!Testing\nPassw0rd!Testing\n' | smbpasswd -a -s Administrator 2>/dev/null || true

echo "[seed] Share content ready"
exec smbd --foreground --no-process-group
