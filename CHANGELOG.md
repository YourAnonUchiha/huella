# Novedades

Todas las fechas en 2026.

## v1.1

**Detección de datos en circulación**
- Marca las filtraciones que ya están en manos de terceros: registros de malware
  (infostealers), contraseñas en texto plano, listas de spam y volcados públicos
  (pastes).
- Detecta infostealers también por el nombre de la brecha (AlienStealerLogs,
  Naz.API, Redline, Raccoon, Lumma, Vidar, Stealc, combolists), no solo con HIBP.
- Aviso de limpiar el equipo antes de cambiar contraseñas cuando apareces en
  registros de malware.
- Informe con sección «En manos de terceros» y contador «en circulación».

**Correcciones (pruebas reales en Debian)**
- Clases de datos reordenadas y mejor traducidas: «Email messages» cuenta como
  mensaje privado y no como correo; «MAC addresses» deja de ser dirección postal
  de riesgo alto; traducidos Genders, Browser user agents y otros.
- Los totales del informe (riesgo alto, en circulación) ya no cuentan dos veces
  la misma brecha vista en varios correos.
- Al cambiar el perfil se regeneran las cartas pendientes con el nuevo nombre y
  país; las cartas de brecha cuyo correo se quita se descartan en vez de
  reasignarse a otro.
- `rastro`: el check de Tor se recalcula aunque la IP esté en caché; aviso de que
  ip-api.com va por HTTP.

**Proyecto**
- Nueva orden `borrar` para eliminar solicitudes sueltas.
- Licencia MIT y cabecera de autoría.
- Herramienta compañera `rastro.py`: triaje OSINT de IPs.

## v1.0

- Mapa de filtraciones con XposedOrNot (y Have I Been Pwned opcional).
- Cartas RGPD de acceso, oposición y supresión para 188 empresas de datos.
- Envío con confirmación (simulación por defecto) y seguimiento de plazos, con
  recordatorios y borrador de reclamación para la AEPD.
- Comprobador de contraseñas filtradas (k-anonymity, sin que salgan del equipo).
