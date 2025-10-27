# 🛡️ Laboratorio Integral de Hacking Ético

Una plataforma educativa completa para aprender técnicas de ciberseguridad y hacking ético en un entorno controlado y seguro.

## 🎯 Características Principales

### 🔧 Herramientas de Seguridad

- **🔍 Escáner de Puertos**: Reconocimiento de red con detección de servicios
- **🔑 Verificador de Contraseñas**: Análisis de fuerza y recomendaciones de seguridad
- **👁️ Cazador de Secretos**: Detección de credenciales y tokens en código
- **🐛 Web Fuzzer**: Descubrimiento de directorios, archivos y parámetros ocultos
- **📊 Analizador de Logs**: Capacidades tipo SIEM para detección de amenazas
- **⚙️ Pipeline de Automatización**: Escaneos integrados y generación de reportes

### 🎯 Aplicación Vulnerable

Aplicación web intencionalmente vulnerable que incluye:

- **SQL Injection**: Bypass de login y extracción de datos
- **Cross-Site Scripting (XSS)**: Stored y Reflected XSS
- **Local File Inclusion (LFI)**: Inclusión de archivos locales
- **IDOR**: Referencias directas a objetos inseguras
- **File Upload**: Carga de archivos sin restricciones
- **Authorization Bypass**: Vulnerabilidades de autorización

## 🚀 Inicio Rápido

### Prerrequisitos

- Python 3.8+
- VS Code (recomendado)
- Git

### Instalación

1. **Clonar el repositorio**:

```bash
git clone <repository-url>
cd hackingetico
```

2. **Instalar dependencias**:

```bash
pip install -r requirements.txt
```

3. **Ejecutar la aplicación**:

```bash
python app.py
```

4. **Acceder al laboratorio**:
   - Abrir navegador en `http://localhost:5000`
   - Para la aplicación vulnerable: `http://localhost:5000/vulnerable`

### Usando VS Code

1. Abrir el proyecto en VS Code
2. Ejecutar la tarea "Run Ethical Hacking Lab" desde el Command Palette (`Ctrl+Shift+P`)
3. O usar `F5` para debug mode

## 📚 Guía de Uso

### Dashboard Principal

El dashboard ofrece:

- Vista general de herramientas disponibles
- Estadísticas de escaneos realizados
- Acceso rápido a funcionalidades principales
- Historial de actividades recientes

### Herramientas de Seguridad

#### 🔍 Escáner de Puertos

- Escanea puertos TCP en hosts locales o autorizados
- Detecta servicios comunes
- Rangos de puertos personalizables
- Resultados detallados con estado y servicios

**Uso típico**:

1. Ir a "Port Scanner"
2. Ingresar target (localhost, 127.0.0.1, etc.)
3. Seleccionar rango de puertos
4. Ejecutar escaneo

#### 🔑 Verificador de Contraseñas

- Análisis de fuerza de contraseñas
- Cálculo de entropía
- Detección de patrones comunes
- Recomendaciones de mejora

**Características evaluadas**:

- Longitud mínima
- Variedad de caracteres
- Patrones secuenciales
- Contraseñas comunes

#### 👁️ Cazador de Secretos

- Escanea archivos en busca de credenciales expuestas
- Patrones para API keys, tokens, contraseñas
- Soporte para múltiples tipos de archivos
- Reportes detallados con ubicaciones

**Tipos de secretos detectados**:

- API Keys (AWS, GitHub, etc.)
- Tokens de acceso
- Contraseñas hardcodeadas
- Strings de conexión a bases de datos
- Claves SSH

#### 🐛 Web Fuzzer

- Descubrimiento de directorios ocultos
- Búsqueda de archivos sensibles
- Testing de parámetros
- Múltiples wordlists incluidas

**Modos de fuzzing**:

- Directorios: Busca directorios ocultos
- Archivos: Descubre archivos específicos
- Parámetros: Testa parámetros GET

#### 📊 Analizador de Logs

- Análisis de logs de seguridad tipo SIEM
- Detección de patrones de ataque
- Identificación de IPs sospechosas
- Alertas automatizadas

**Tipos de análisis**:

- Detección de ataques SQL Injection
- Identificación de intentos XSS
- Análisis de fuerza bruta
- Patrones de reconocimiento

#### ⚙️ Pipeline de Automatización

- Escaneos automatizados completos
- Combinación de múltiples herramientas
- Generación automática de reportes
- Programación de escaneos periódicos

### Aplicación Vulnerable

#### Credenciales de Prueba

```
Usuario: admin    | Contraseña: admin123
Usuario: user     | Contraseña: password
Usuario: test     | Contraseña: test123
```

#### Vulnerabilidades Incluidas

**SQL Injection**:

- Login form vulnerable
- Payloads de ejemplo: `' OR '1'='1'--`, `admin'--`
- Búsqueda vulnerable a SQLi

**Cross-Site Scripting**:

- XSS Reflejado en búsqueda
- XSS Almacenado en comentarios
- Payloads: `<script>alert('XSS')</script>`

**Local File Inclusion**:

- Parámetro `page` en perfil
- Ejemplo: `?page=../../../etc/passwd`

**IDOR (Insecure Direct Object References)**:

- API endpoint `/api/user/<id>`
- Acceso a datos de otros usuarios

**File Upload**:

- Sin validación de tipos de archivo
- Posible ejecución de código

**Authorization Bypass**:

- Parámetro `admin=1` para bypass
- Manipulación de sesiones

## 🔒 Consideraciones de Seguridad

### ⚠️ USO EXCLUSIVAMENTE EDUCATIVO

**IMPORTANTE**: Esta herramienta está diseñada únicamente para:

- Aprendizaje de ciberseguridad
- Entornos de laboratorio controlados
- Testing en sistemas propios
- Educación en hacking ético

### 🚫 Restricciones Legales

**NO USAR PARA**:

- Ataques a sistemas no autorizados
- Actividades ilegales o maliciosas
- Testing sin permisos explícitos
- Entornos de producción

### 🛡️ Medidas de Seguridad Implementadas

1. **Restricciones de Targets**:

   - Solo localhost y redes locales permitidas
   - Validación de IPs y hostnames
   - Límites en rangos de puertos

2. **Límites de Recursos**:

   - Timeouts en operaciones de red
   - Límites en número de archivos escaneados
   - Protección contra DoS accidental

3. **Logging de Actividades**:
   - Registro de todas las operaciones
   - Timestamps para auditoría
   - Alertas de uso sospechoso

## 📊 Generación de Reportes

### Tipos de Reportes

- **JSON**: Datos estructurados para procesamiento
- **HTML**: Reportes visuales completos
- **Dashboard**: Métricas en tiempo real

### Contenido de Reportes

- Resumen ejecutivo
- Hallazgos detallados
- Recomendaciones de seguridad
- Evidencias técnicas
- Timeline de actividades

## 🛠️ Arquitectura Técnica

### Stack Tecnológico

- **Backend**: Python 3.8+ con Flask
- **Base de Datos**: SQLite
- **Frontend**: HTML5, CSS3, Bootstrap 5, JavaScript
- **Seguridad**: Herramientas personalizadas en Python

### Estructura del Proyecto

```
hackingetico/
├── app.py                 # Aplicación principal Flask
├── requirements.txt       # Dependencias Python
├── app/
│   ├── static/           # Archivos estáticos (CSS, JS)
│   └── templates/        # Plantillas HTML
├── tools/                # Herramientas de seguridad
│   ├── port_scanner.py
│   ├── password_checker.py
│   ├── secret_hunter.py
│   ├── web_fuzzer.py
│   ├── log_analyzer.py
│   ├── automation_pipeline.py
│   └── report_generator.py
├── vulnerable_app/       # Aplicación vulnerable
├── logs/                 # Logs del sistema
├── reports/              # Reportes generados
└── docker/               # Configuración Docker
```

### Flujo de Datos

1. **UI Web** → Envía requests a Flask API
2. **Flask Backend** → Procesa requests y ejecuta herramientas
3. **Herramientas** → Realizan escaneos y análisis
4. **Base de Datos** → Almacena resultados y configuración
5. **Generador de Reportes** → Crea reportes en múltiples formatos

## 🐳 Containerización (Próximamente)

### Docker Support

```bash
# Construir imagen
docker build -t hacking-lab .

# Ejecutar contenedor
docker run -p 5000:5000 hacking-lab

# Docker Compose para entorno completo
docker-compose up -d
```

## 🤝 Contribuciones

### Áreas de Mejora

- Nuevas herramientas de seguridad
- Vulnerabilidades adicionales en la app de prueba
- Mejoras en la interfaz de usuario
- Optimizaciones de rendimiento
- Documentación adicional

### Proceso de Contribución

1. Fork del repositorio
2. Crear rama feature (`git checkout -b feature/nueva-herramienta`)
3. Commit cambios (`git commit -am 'Agrega nueva herramienta'`)
4. Push a la rama (`git push origin feature/nueva-herramienta`)
5. Crear Pull Request

## 📖 Recursos de Aprendizaje

### Lecturas Recomendadas

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- Web Application Security Testing
- Network Security Fundamentals
- Ethical Hacking Methodologies

### Plataformas de Práctica

- [OWASP WebGoat](https://webgoat.github.io/WebGoat/)
- [DVWA](http://www.dvwa.co.uk/)
- [HackTheBox](https://www.hackthebox.eu/)
- [VulnHub](https://www.vulnhub.com/)

### Certificaciones Relevantes

- CEH (Certified Ethical Hacker)
- OSCP (Offensive Security Certified Professional)
- CISSP (Certified Information Systems Security Professional)
- Security+ (CompTIA Security+)

## 📋 Troubleshooting

### Problemas Comunes

**Error: Puerto 5000 en uso**

```bash
# Cambiar puerto en app.py
app.run(host='0.0.0.0', port=8080, debug=True)
```

**Error: Módulos no encontrados**

```bash
# Reinstalar dependencias
pip install -r requirements.txt
```

**Error: Permisos de escritura**

```bash
# Verificar permisos en directorios logs/ y reports/
chmod 755 logs reports
```

**Escaneo de puertos falla**

```bash
# Verificar que el target sea válido y accesible
ping localhost
```

### Logs del Sistema

Los logs se almacenan en:

- `logs/app.log`: Log principal de la aplicación
- `logs/security.log`: Log de eventos de seguridad
- `reports/`: Reportes generados

## 🔄 Actualizaciones y Versiones

### Versión Actual: 1.0.0

- Implementación inicial completa
- 6 herramientas de seguridad
- Aplicación vulnerable con 6 tipos de vulnerabilidades
- Sistema de reportes automático
- Interface web responsive

### Roadmap Futuro

- **v1.1**: Soporte Docker completo
- **v1.2**: Herramientas adicionales (network sniffer, vulnerability scanner)
- **v1.3**: Dashboard mejorado con gráficos
- **v2.0**: Arquitectura distribuida y APIs REST

## 📞 Soporte y Contacto

### Reportar Issues

- Usar GitHub Issues para reportar bugs
- Incluir logs relevantes y pasos para reproducir
- Especificar sistema operativo y versión de Python

### Preguntas Frecuentes

**P: ¿Puedo usar esto en mi red corporativa?**
R: Solo con autorización explícita y en entornos de prueba aislados.

**P: ¿Es legal usar estas herramientas?**
R: Sí, cuando se usan en sistemas propios o con permisos explícitos.

**P: ¿Funciona en Windows/Mac/Linux?**
R: Sí, es multiplataforma gracias a Python.

## 📄 Licencia

Este proyecto está bajo licencia educativa. Ver `LICENSE` para más detalles.

---

## ⚠️ Descargo de Responsabilidad

**ESTE SOFTWARE ES PROPORCIONADO "TAL COMO ESTÁ" SIN GARANTÍAS DE NINGÚN TIPO.**

Los autores no se hacen responsables por el mal uso de estas herramientas. El usuario es completamente responsable de cumplir con todas las leyes y regulaciones aplicables en su jurisdicción.

**USE EXCLUSIVAMENTE PARA FINES EDUCATIVOS Y EN ENTORNOS AUTORIZADOS.**

---

_Desarrollado con 💚 para la comunidad de ciberseguridad educativa_
