#!/system/bin/sh
# Sesión 12 — uninstall limpio e idempotente de BootRoot / Shizuku-Next / artefactos.
# Uso: sh /data/local/tmp/uninstall_all.sh [--no-reboot]
PATH=/system/bin:/system/xbin:/vendor/bin:$PATH
NO_REBOOT=0
if [ "$1" = "--no-reboot" ]; then NO_REBOOT=1; fi

echo "=== uninstall_all start $(date) ==="

echo "--- a) detener BootRoot ---"
if [ -n "$(pm path dev.local.bootroot 2>/dev/null)" ]; then
  am force-stop dev.local.bootroot 2>&1 && echo "force-stop dev.local.bootroot: ok" || echo "force-stop dev.local.bootroot: failed (continuing)"
else
  echo "dev.local.bootroot not installed (skip)"
fi

echo "--- b) desinstalar BootRoot ---"
if [ -n "$(pm path dev.local.bootroot 2>/dev/null)" ]; then
  pm uninstall dev.local.bootroot 2>&1
else
  echo "dev.local.bootroot already absent (skip)"
fi

echo "--- c) desinstalar Shizuku-Next ---"
SHIZUKU_PKGS="$(pm list packages 2>/dev/null | grep -i shizuku | sed 's/^package://')"
if [ -n "$SHIZUKU_PKGS" ]; then
  for p in $SHIZUKU_PKGS; do
    echo "uninstalling $p"
    pm uninstall "$p" 2>&1
  done
else
  echo "no shizuku package installed (skip)"
fi
echo "remaining shizuku/bootroot packages:"
pm list packages 2>/dev/null | grep -iE 'shizuku|bootroot' || echo "  (none)"

echo "--- s15-a) detener daemon su ---"
if [ -f /data/local/tmp/su_daemon.pid ]; then
  SU_DAEMON_PID="$(cat /data/local/tmp/su_daemon.pid 2>/dev/null)"
  if [ -n "$SU_DAEMON_PID" ]; then
    kill "$SU_DAEMON_PID" 2>/dev/null || true
  fi
  echo "kill su_daemon pid=${SU_DAEMON_PID:-none} attempted"
else
  echo "su_daemon.pid absent (skip)"
fi
# también pkill su_daemon por si el PID está stale
pkill -f su_daemon 2>/dev/null || true

echo "--- s15-b) desmontar bind mounts (orden inverso al montaje) ---"
umount /data/local/sbin/su 2>/dev/null || true
umount /data/local/bin/su 2>/dev/null || true
umount /data/local/xbin/su 2>/dev/null || true
umount /system/bin 2>/dev/null || umount -l /system/bin 2>/dev/null || true
# verificar que /system/bin vuelve a ser el original
ls /system/bin 2>/dev/null | head

echo "--- s15-c) borrar copia sombra y archivos de trabajo ---"
rm -rf /data/local/tmp/.su_bin_shadow 2>/dev/null || true
rm -f /data/local/tmp/su /data/local/tmp/su_daemon 2>/dev/null || true
rm -f /data/local/tmp/su_setup.sh /data/local/tmp/su.log 2>/dev/null || true
rm -f /data/local/tmp/su.sock /data/local/tmp/su_daemon.pid 2>/dev/null || true
rm -f /data/local/tmp/su_setup.sh.bak 2>/dev/null || true
rm -f /data/local/xbin/su /data/local/bin/su /data/local/sbin/su 2>/dev/null || true
rmdir /data/local/xbin /data/local/bin /data/local/sbin 2>/dev/null || true

echo "=== POST-UNINSTALL CHECK ==="
echo "su in PATH: $(which su 2>/dev/null || echo 'none')"
echo "bind mounts: $(mount | grep -E 'su_bin_shadow|/system/bin ' | wc -l)"
echo "daemon pid: $(cat /data/local/tmp/su_daemon.pid 2>/dev/null || echo 'none')"
echo "sock: $(ls /data/local/tmp/su.sock 2>/dev/null || echo 'none')"
echo "shadow: $(ls -d /data/local/tmp/.su_bin_shadow 2>/dev/null || echo 'none')"

echo "--- d) borrar archivos de trabajo ---"
rm -rf /data/local/tmp/auto_root* /data/local/tmp/poc_* /data/local/tmp/mod_*.ko 2>/dev/null
rm -f /data/local/tmp/run_as /data/local/tmp/setup_termux.sh /data/local/tmp/root_setup_test.sh \
      /data/local/tmp/root_diag.sh /data/local/tmp/termux_test.sh /data/local/tmp/rish \
      /data/local/tmp/rish_shizuku.dex /data/local/tmp/10_auto_root.sh 2>/dev/null
rm -f /sdcard/auto_root_log.txt /sdcard/termux_test_log.txt 2>/dev/null
echo "remaining /data/local/tmp entries (matches auto_root/poc_/mod_.ko):"
ls -la /data/local/tmp 2>/dev/null | grep -E 'auto_root|poc_|mod_.*\.ko' || echo "  (none)"

echo "--- e) revocar WRITE_SECURE_SETTINGS si estaba concedido ---"
if [ -n "$(pm path dev.local.bootroot 2>/dev/null)" ]; then
  pm revoke dev.local.bootroot android.permission.WRITE_SECURE_SETTINGS 2>&1 || true
else
  echo "dev.local.bootroot absent; permission gone with uninstall (skip)"
fi
for p in $SHIZUKU_PKGS; do
  if [ -n "$(pm path "$p" 2>/dev/null)" ]; then
    pm revoke "$p" android.permission.WRITE_SECURE_SETTINGS 2>&1 || true
  fi
done

echo "--- f) desactivar wireless debugging ---"
CUR_WIFI="$(settings get global adb_wifi_enabled 2>/dev/null)"
if [ "$CUR_WIFI" = "0" ]; then
  echo "adb_wifi_enabled already 0 (skip)"
else
  settings put global adb_wifi_enabled 0 2>&1
  echo "adb_wifi_enabled now: $(settings get global adb_wifi_enabled 2>/dev/null)"
fi

echo "--- g) revocar accesibilidad de Shizuku/BootRoot ---"
CUR_A11Y="$(settings get secure enabled_accessibility_services 2>/dev/null)"
echo "before: $CUR_A11Y"
if [ "$CUR_A11Y" = "null" ] || [ -z "$CUR_A11Y" ]; then
  echo "no enabled accessibility services (skip)"
else
  OUT=""
  OLDIFS="$IFS"
  IFS=:
  for s in $CUR_A11Y; do
    case "$s" in
      *moe.shizuku.privileged.api*|*dev.local.bootroot*)
        echo "removing: $s" ;;
      *)
        OUT="${OUT:+$OUT:}$s" ;;
    esac
  done
  IFS="$OLDIFS"
  if [ -z "$OUT" ]; then
    settings delete secure enabled_accessibility_services 2>&1
    echo "accessibility list emptied"
  else
    settings put secure enabled_accessibility_services "$OUT" 2>&1
    echo "kept: $OUT"
  fi
  AFTER="$(settings get secure enabled_accessibility_services 2>/dev/null)"
  if [ "$AFTER" = "null" ] || [ -z "$AFTER" ]; then
    settings put secure accessibility_enabled 0 2>&1
    echo "accessibility_enabled=0"
  fi
fi

echo "--- h) borrar grants de Shizuku ---"
for f in /data/user_de/0/com.android.shell/shizuku.json /data/system/shizuku.json; do
  if [ -e "$f" ]; then
    rm -f "$f" 2>&1 && echo "removed $f" || echo "could not remove $f"
  else
    echo "$f already absent (skip)"
  fi
done
ls -l /data/user_de/0/com.android.shell/shizuku.json 2>&1 || true

echo "--- i) rmmod módulos cargados ---"
MODS="$(cut -d' ' -f1 /proc/modules 2>/dev/null | grep -E '^mod_kdp_root|^mod_test$' | tr '\n' ' ')"
if [ -z "$MODS" ]; then
  echo "no mod_kdp_root*/mod_test loaded (skip)"
else
  for m in $MODS; do
    if rmmod "$m" 2>&1; then
      echo "rmmod $m: ok"
    else
      echo "rmmod $m: failed (need root/CAP_SYS_MODULE; reboot will clear)"
    fi
  done
fi
cut -d' ' -f1 /proc/modules 2>/dev/null | grep -E '^mod_kdp_root|^mod_test$' || echo "/proc/modules: clean of mod_kdp_root*/mod_test"

echo "--- extra: restos de Termux de Sesión 11 ---"
if [ -d /data/data/com.termux/files/home ]; then
  rm -rf /data/data/com.termux/files/home/.rish 2>/dev/null && echo "removed Termux .rish (if present)" || echo "skip Termux .rish"
  rm -f /data/data/com.termux/files/home/.termux/boot/10_auto_root.sh \
        /data/data/com.termux/files/home/termux_test.sh 2>/dev/null && echo "removed Termux boot script (if present)" || echo "skip Termux boot script"
else
  echo "Termux home not accessible/absent (skip)"
fi

echo "--- estado pre-reboot ---"
echo "getenforce: $(getenforce 2>/dev/null)"
echo "adb_wifi_enabled: $(settings get global adb_wifi_enabled 2>/dev/null)"
echo "service.adb.tls.port: $(getprop service.adb.tls.port 2>/dev/null)"
pm list packages 2>/dev/null | grep -iE 'shizuku|bootroot' || echo "packages shizuku/bootroot: none"

echo "=== uninstall_all end $(date) ==="
if [ "$NO_REBOOT" = "1" ]; then
  echo "reboot skipped (--no-reboot)"
else
  echo "rebooting..."
  sync
  reboot
fi
