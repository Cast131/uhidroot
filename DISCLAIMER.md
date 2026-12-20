# Aviso legal

Este repositorio y su contenido se proporcionan para **investigación de
seguridad y educación en dispositivos propios**, y solo donde tengas
autorización explícita para probarlos.

- **Solo dispositivo propio.** No ejecutes esta cadena contra un
  dispositivo que no sea tuyo o sobre el que no tengas permiso de
  modificar. El acceso no autorizado a dispositivos y redes es ilegal en
  muchas jurisdicciones.
- **Sin garantía.** El software y la documentación se proporcionan “TAL
  CUAL”, sin garantía de ningún tipo, expresa o implícita, incluidas, entre
  otras, las garantías de comerciabilidad, idoneidad para un fin
  concreto y no infracción.
- **Riesgo de daño.** La explotación de kernel, la carga de módulos, los
  cambios de SELinux y los reinicios pueden bloquear un dispositivo,
  corromper datos, activar mecanismos de seguridad o garantía (incluido
  Knox) o dejar el dispositivo en un estado menos seguro. Los autores no
  se responsabilizan de daños, pérdida de datos, fallos del dispositivo,
  anulación de garantía ni consecuencias legales.
- **No es un root persistente.** Esta cadena produce un proceso root
  efímero en memoria y lo re-aplica en el arranque; deja SELinux
  Permissive y no instala un daemon `su` clásico ni KernelSU. Lee las
  limitaciones en [docs/writeup.md](docs/writeup.md) antes de usarla.
- **Dependencia de vulnerabilidades.** La cadena depende de
  vulnerabilidades públicas del kernel (CVE-2026-98499 y CVE-2026-99491) y
  de un comportamiento de vendor que puede parchearse en cualquier
  momento. Una actualización de firmware puede romper la cadena o cambiar
  el estado del dispositivo.
- **Sin afiliación.** Este proyecto no está afiliado, respaldado ni
  soportado por Samsung, Google, Android Open Source Project, Shizuku,
  KernelSU ni los investigadores upstream de los CVE. Todo trabajo de
  terceros sigue bajo sus respectivas licencias; consulta
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Cumplimiento.** Eres responsable de cumplir todas las leyes,
  regulaciones, términos de servicio y condiciones de garantía aplicables
  en tu jurisdicción. No uses este material para obtener acceso no
  autorizado, eludir la seguridad de sistemas de terceros o causar daños.

Si no estás de acuerdo con estos términos, no uses este repositorio.
