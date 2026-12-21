#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Session 15: called as root from auto_root_cmd.sh after --su-daemon.
# Exposes /data/local/tmp/su at common root-checker paths using bind mounts
# only (no persistent /system changes), preserving SELinux labels.
exec >>/data/local/tmp/su_setup.log 2>&1
echo "=== su_setup start $(date) ==="
id
getenforce

SHADOW=/data/local/tmp/.su_bin_shadow
rm -rf "$SHADOW"
mkdir -p "$SHADOW"
cp -a /system/bin/. "$SHADOW/" || { echo "COPY_FAILED"; exit 1; }
cp /data/local/tmp/su "$SHADOW/su" || { echo "COPY_SU_FAILED"; exit 1; }
chmod 755 "$SHADOW/su"
chcon -h u:object_r:system_file:s0 "$SHADOW/su" 2>/dev/null

# Copy the original SELinux label of every /system/bin entry into the shadow.
# Grouping by context keeps the number of chcon invocations small (boot time).
find /system/bin -type d 2>/dev/null | while IFS= read -r d; do
  rel=${d#/system/bin}
  rel=${rel#/}
  if [ -n "$rel" ]; then
    dst="$SHADOW/$rel"
  else
    dst="$SHADOW"
  fi
  dctx="$(ls -ldZ "$d" 2>/dev/null | awk '{print $5}')"
  if [ -n "$dctx" ]; then
    chcon -h "$dctx" "$dst" 2>/dev/null
  fi
  ls -lZ "$d" 2>/dev/null | awk -v dst="$d" -v out="$SHADOW" '
    /^total / {next}
    NF < 9 {next}
    {
      ctx=$5;
      name=$0;
      sub(/^([^ ]+ +){8}/, "", name);
      sub(/ -> .*$/, "", name);
      if (name == "") next;
      rel = dst;
      sub(/^\/system\/bin\/?/, "", rel);
      if (rel == "")
        files[ctx] = files[ctx] " " out "/" name;
      else
        files[ctx] = files[ctx] " " out "/" rel "/" name;
    }
    END { for (c in files) printf "chcon -h %s%s 2>/dev/null\n", c, files[c]; }
  ' | /system/bin/sh
done

echo "=== labels in shadow ==="
ls -lZ "$SHADOW/sh" "$SHADOW/cmd" "$SHADOW/toybox" "$SHADOW/su" 2>&1

mount --bind "$SHADOW" /system/bin
echo "bind /system/bin rc=$?"
ls -lZ /system/bin/sh /system/bin/cmd /system/bin/su 2>&1
/system/bin/id

# Optional extra paths under /data (not scanned by Root Checker Basic 6.5.12,
# but common in other root tools).
for d in /data/local/xbin /data/local/bin /data/local/sbin; do
  mkdir -p "$d"
  touch "$d/su"
  chmod 755 "$d/su"
  mount --bind /data/local/tmp/su "$d/su"
  echo "bind $d/su rc=$?"
done

i=0
while [ ! -S /data/local/tmp/su.sock ] && [ "$i" -lt 10 ]; do
  sleep 1
  i=$((i+1))
done
echo "socket wait=$i"
ls -l /data/local/tmp/su.sock /data/local/tmp/su_daemon.pid 2>&1
cat /data/local/tmp/su.log 2>&1 | tail -5

echo "=== verify files ==="
ls -l /system/bin/su /data/local/tmp/su.sock /data/local/tmp/su_daemon.pid 2>&1
if [ -x /system/bin/su ] && [ -S /data/local/tmp/su.sock ]; then
  echo "su_setup_ok=1"
else
  echo "su_setup_ok=0"
fi
echo "=== su_setup end $(date) ==="
