# Requisitos originales

Proyecto montado para mapear y monitoreare la infrastructura en internet de los ASN.Analizando los prefixes de rangos de cada AS .
- Objetivo

Localizar maquinas en mi AS que no deberian estar ahi

- Requisitos


Herramienta simple y funcional Centrada en la velocidad

Lenguaje de programación mas rápido posible mara redes y más optimo.

Valora tu si usar docker o no , estoy usando una vm de kali, no quiero instalar cosas dos veces.

- Funciones
1. Base de datos de guardado rápida y accesible. Tiene  que ser algo que todas las herramientas entiendan bien (msf,nmap,cualquier otra herramienta de formato comun)
2. Servicios optimizados siempre corriendo.
3. Gestión separada por AS{}
4. Generador de posibles IPs segun rango para posterior búsqueda.
5. Carga manual de rangos si la importación manual de rangos segun as no funciona.
6. Máquina existente determinista mediante ping y/o TCP al 80/443 u otro metodo legal y eficaz que sea rapido
7. devolverá una carpeta dividida en mas carpetas con rangos con una lista de ips pertenecientes a cada rango siempre que se haya cumplido la condicion para determinarlo máquina activa.
/ASXXXX/203.0.113.0_24/alives.txt
8. Ejecución mediante shell con progreso en la tty (consola)
9. Resiliencia, ser capaz de recuperarse de caidas, timeouts etc y recuperar el trabajo.
10. Shell amigable como msf u otra consola de herramienta.
11. Funcionalidad de automatizar sonda ella sola.
12. Conservar diffs para saber que da y que no da en que momento
13. Conservar metadatos utiles para el estudio (ms, ttl,..). Traceroute de momento no que es lento.
