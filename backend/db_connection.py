from flask import Flask, jsonify, request
from flask_cors import CORS
import oracledb
from datetime import datetime
import traceback
import hashlib
import re
import time
import random


app = Flask(__name__)
CORS(app)


USERNAME = "cib500_03"
PASSWORD = "dRg%500/03."
DSN = "200.13.89.10:1521/pdbcib.lci.ulsa.mx"


# ===== FUNCIONES AUXILIARES =====


def get_connection():
    """Conectar a Oracle"""
    try:
        conn = oracledb.connect(user=USERNAME, password=PASSWORD, dsn=DSN)
        return conn
    except Exception as e:
        print(f"❌ Error: {e}")
        return None


def lob_to_string(lob_object):
    """Convierte LOB de Oracle a string"""
    if lob_object is None:
        return None
    if isinstance(lob_object, (str, int, float)):
        return lob_object
    try:
        return str(lob_object.read())
    except:
        return str(lob_object)


def calcular_estado(fecha_cierre):
    """Calcula el estado de una licitación basado en la fecha de cierre"""
    try:
        hoy = datetime.now().date()
        if isinstance(fecha_cierre, str):
            fecha_cierre = datetime.strptime(str(fecha_cierre).split()[0], '%Y-%m-%d').date()
        elif hasattr(fecha_cierre, 'date'):
            fecha_cierre = fecha_cierre.date()
        
        if fecha_cierre < hoy:
            return 'CERRADA'
        else:
            dias_restantes = (fecha_cierre - hoy).days
            if dias_restantes == 0:
                return 'CIERRA HOY'
            elif dias_restantes <= 7:
                return f'Cierra en {dias_restantes} días'
            else:
                return 'ABIERTA'
    except:
        return 'ABIERTA'


def hash_password(password):
    """Hashear contraseña con SHA256"""
    return hashlib.sha256(password.encode()).hexdigest()


def validar_email(email):
    """Validar formato de email"""
    patron = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(patron, email) is not None


def validar_password(password):
    """Validar contraseña: mínimo 8 caracteres, al menos 1 número"""
    if len(password) < 8:
        return False, "Mínimo 8 caracteres requeridos"
    if not any(char.isdigit() for char in password):
        return False, "Debe contener al menos 1 número"
    return True, "OK"


# ===== AUTENTICACIÓN =====


@app.route('/api/login', methods=['POST'])
def login():
    """Login de usuario"""
    try:
        data = request.get_json()
        email = data.get('email', '').strip()
        password = data.get('password', '')
        
        if not email or not password:
            return jsonify({'error': 'Email y contraseña requeridos'}), 400
        
        connection = get_connection()
        if not connection:
            return jsonify({'error': 'Error de conexión a la BD'}), 500
        
        cursor = connection.cursor()
        
        # Buscar usuario por email
        query = """
            SELECT cve_usuario, username, email, nombre, apellido, activo, hash_password
            FROM USUARIO 
            WHERE email = :email AND activo = 'Y'
        """
        cursor.execute(query, {'email': email})
        resultado = cursor.fetchone()
        
        if not resultado:
            cursor.close()
            connection.close()
            return jsonify({'error': 'Usuario no encontrado. ¿Deseas crear una cuenta?'}), 404
        
        # Extraer datos
        cve_usuario, username, email_bd, nombre, apellido, activo, hash_bd = resultado
        
        # Verificar contraseña
        password_hash = hash_password(password)
        
        if password_hash != hash_bd:
            cursor.close()
            connection.close()
            return jsonify({'error': 'Contraseña incorrecta'}), 401
        
        # Login exitoso
        cursor.close()
        connection.close()
        
        return jsonify({
            'success': True,
            'usuario': {
                'cve_usuario': cve_usuario,
                'username': username,
                'email': email_bd,
                'nombre': nombre,
                'apellido': apellido
            },
            'mensaje': f'Bienvenido {nombre}'
        }), 200
        
    except Exception as e:
        print(f"❌ Error login: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/registro', methods=['POST'])
def registro():
    """Registro de nuevo usuario"""
    try:
        data = request.get_json()
        username = data.get('username', '').strip()
        email = data.get('email', '').strip()
        password = data.get('password', '')
        nombre = data.get('nombre', '').strip()
        apellido = data.get('apellido', '').strip()
        
        # Validaciones
        if not username or not email or not password or not nombre or not apellido:
            return jsonify({'error': 'Todos los campos son requeridos'}), 400
        
        # Validar email
        if not validar_email(email):
            return jsonify({'error': 'Email inválido'}), 400
        
        # Validar contraseña
        es_valida, mensaje = validar_password(password)
        if not es_valida:
            return jsonify({'error': mensaje}), 400
        
        connection = get_connection()
        if not connection:
            return jsonify({'error': 'Error de conexión a la BD'}), 500
        
        cursor = connection.cursor()
        
        # Verificar si email ya existe
        query_check_email = "SELECT cve_usuario FROM USUARIO WHERE email = :email"
        cursor.execute(query_check_email, {'email': email})
        if cursor.fetchone():
            cursor.close()
            connection.close()
            return jsonify({'error': 'Este email ya está registrado'}), 409
        
        # Verificar si username ya existe
        query_check_username = "SELECT cve_usuario FROM USUARIO WHERE username = :username"
        cursor.execute(query_check_username, {'username': username})
        if cursor.fetchone():
            cursor.close()
            connection.close()
            return jsonify({'error': 'Este usuario ya está registrado'}), 409
        
        # Crear nuevo usuario
        password_hash = hash_password(password)
        
        # Obtener siguiente CVE_USUARIO
        cursor.execute("SELECT MAX(cve_usuario) FROM USUARIO")
        max_cve = cursor.fetchone()[0]
        new_cve = (max_cve or 0) + 1
        
        query_insert = """
            INSERT INTO USUARIO (cve_usuario, username, email, hash_password, nombre, apellido, activo)
            VALUES (:cve, :username, :email, :hash_password, :nombre, :apellido, 'Y')
        """
        
        cursor.execute(query_insert, {
            'cve': new_cve,
            'username': username,
            'email': email,
            'hash_password': password_hash,
            'nombre': nombre,
            'apellido': apellido
        })
        
        connection.commit()
        
        # Asignar rol por defecto (Licitante = 3)
        try:
            cursor.execute(
                "INSERT INTO USUARIO_ROL (cve_usuario, cve_rol, fecha_asignacion) VALUES (:cve_usuario, 3, SYSTIMESTAMP)",
                {'cve_usuario': new_cve}
            )
            connection.commit()
        except:
            pass  # Si hay error al asignar rol, no afecta el registro
        
        cursor.close()
        connection.close()
        
        return jsonify({
            'success': True,
            'mensaje': f'Cuenta creada exitosamente. Bienvenido {nombre}',
            'usuario': {
                'cve_usuario': new_cve,
                'username': username,
                'email': email,
                'nombre': nombre,
                'apellido': apellido
            }
        }), 201
        
    except Exception as e:
        print(f"❌ Error en registro: {e}")
        return jsonify({'error': f'Error al crear cuenta: {str(e)}'}), 500


# ===== LICITACIONES GET (LISTADO) =====


@app.route('/api/licitaciones', methods=['GET'])
def get_licitaciones():
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar'}), 500
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT L.CVE_LICITACION, L.FOLIO, C.ALIAS, C.RAZON_SOCIAL, L.TITULO,
            L.DESCRIPCION, L.PRESUPUESTO_TOPE, L.FECHA_CIERRE
            FROM LICITACION L
            JOIN CLIENTE C ON L.CVE_CLIENTE = C.CVE_CLIENTE
            WHERE L.FECHA_ELIMINADO IS NULL
            ORDER BY L.FECHA_CIERRE DESC
        """)
        result = []
        for row in cursor.fetchall():
            estado = calcular_estado(row[7])
            result.append({
                'CVE_LICITACION': row[0],
                'FOLIO': row[1],
                'CLIENTE_ALIAS': row[2],
                'CLIENTE': row[3],
                'TITULO': lob_to_string(row[4]),
                'DESCRIPCION': lob_to_string(row[5]),
                'PRESUPUESTO': float(row[6]) if row[6] else 0,
                'FECHA_CIERRE': str(row[7]) if row[7] else None,
                'ESTADO': estado
            })
        return jsonify(result), 200
    except Exception as e:
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== LICITACIONES GET (POR ID) =====


@app.route('/api/licitaciones/<int:licitacion_id>', methods=['GET'])
def get_licitacion(licitacion_id):
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar'}), 500
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT L.CVE_LICITACION, L.FOLIO, C.ALIAS, C.RAZON_SOCIAL, L.TITULO,
            L.DESCRIPCION, L.PRESUPUESTO_TOPE, L.FECHA_CIERRE
            FROM LICITACION L
            JOIN CLIENTE C ON L.CVE_CLIENTE = C.CVE_CLIENTE
            WHERE L.CVE_LICITACION = :id
        """, {'id': licitacion_id})
        row = cursor.fetchone()
        if not row:
            return jsonify({'error': 'No encontrado'}), 404
        return jsonify({
            'CVE_LICITACION': row[0],
            'FOLIO': row[1],
            'CLIENTE_ALIAS': row[2],
            'CLIENTE': row[3],
            'TITULO': lob_to_string(row[4]),
            'DESCRIPCION': lob_to_string(row[5]),
            'PRESUPUESTO': float(row[6]) if row[6] else 0,
            'FECHA_CIERRE': str(row[7]) if row[7] else None,
        }), 200
    except Exception as e:
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== CREAR LICITACIÓN POST =====


@app.route('/api/licitaciones', methods=['POST'])
def create_licitacion():
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar a la BD'}), 500
    try:
        data = request.get_json()
        campos_requeridos = ['folio', 'cve_cliente', 'titulo', 'fecha_cierre', 'presupuesto_maximo']
        for campo in campos_requeridos:
            if campo not in data or not data[campo]:
                return jsonify({'error': f'Campo requerido faltante: {campo}'}), 400
        
        cursor = connection.cursor()
        cursor.execute("SELECT MAX(CVE_LICITACION) FROM LICITACION")
        max_cve = cursor.fetchone()[0]
        new_cve = (max_cve or 0) + 1
        
        cursor.execute("""
            INSERT INTO LICITACION (
            CVE_LICITACION, FOLIO, CVE_CLIENTE, TITULO, DESCRIPCION,
            PRESUPUESTO_TOPE, FECHA_PUBLICACION, FECHA_CIERRE, FECHA_ELIMINADO
            ) VALUES (
            :cve, :folio, :cve_cliente, :titulo, :descripcion,
            :presupuesto_tope, TO_DATE(:fecha_publicacion, 'YYYY-MM-DD'),
            TO_DATE(:fecha_cierre, 'YYYY-MM-DD'), NULL
            )
        """, {
            'cve': new_cve,
            'folio': data['folio'],
            'cve_cliente': int(data['cve_cliente']),
            'titulo': data['titulo'],
            'descripcion': data.get('descripcion', ''),
            'presupuesto_tope': float(data['presupuesto_maximo']),
            'fecha_publicacion': data.get('fecha_publicacion', datetime.now().strftime('%Y-%m-%d')),
            'fecha_cierre': data['fecha_cierre']
        })
        connection.commit()
        print(f"✅ Licitación creada: CVE={new_cve}, FOLIO={data['folio']}")
        return jsonify({
            'mensaje': 'Licitación creada exitosamente',
            'CVE_LICITACION': new_cve,
            'FOLIO': data['folio']
        }), 201
    except oracledb.IntegrityError as e:
        connection.rollback()
        print(f"❌ Error de Integridad: {e}")
        return jsonify({'error': 'El FOLIO ya existe en la base de datos'}), 400
    except Exception as e:
        connection.rollback()
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== REQUISITOS GET =====


@app.route('/api/licitaciones/<int:licitacion_id>/requisitos', methods=['GET'])
def get_requisitos(licitacion_id):
    connection = get_connection()
    if not connection:
        return jsonify([]), 200
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT R.NOMBRE, R.DESCRIPCION, R.TIPO
            FROM REQUISITO R
            JOIN LICITACION_REQUISITO LR ON R.CVE_REQUISITO = LR.CVE_REQUISITO
            WHERE LR.CVE_LICITACION = :id
            ORDER BY R.CVE_REQUISITO
        """, {'id': licitacion_id})
        result = []
        for row in cursor.fetchall():
            result.append({
                'DESCRIPCION': lob_to_string(row[0]),
                'DETALLE': lob_to_string(row[1]),
                'TIPO_REQUISITO': lob_to_string(row[2])
            })
        return jsonify(result), 200
    except Exception as e:
        print(f"⚠️ Error: {e}")
        return jsonify([]), 200
    finally:
        cursor.close()
        connection.close()


# ===== JUNTAS GET =====


@app.route('/api/licitaciones/<int:licitacion_id>/juntas', methods=['GET'])
def get_juntas(licitacion_id):
    connection = get_connection()
    if not connection:
        return jsonify([]), 200
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT FECHA_HORA, LUGAR, NOTAS, TIPO_EVENTO
            FROM JUNTA_ACLARACION
            WHERE CVE_LICITACION = :id
            ORDER BY FECHA_HORA DESC
        """, {'id': licitacion_id})
        result = []
        for row in cursor.fetchall():
            result.append({
                'FECHA': str(row[0]) if row[0] else None,
                'LUGAR': lob_to_string(row[1]) if row[1] else 'Lugar no especificado',
                'DESCRIPCION': lob_to_string(row[2]) if row[2] else 'Sin descripción',
                'TIPO': lob_to_string(row[3]) if row[3] else 'Junta'
            })
        return jsonify(result), 200
    except Exception as e:
        print(f"⚠️ Error: {e}")
        return jsonify([]), 200
    finally:
        cursor.close()
        connection.close()


# ===== PROPUESTAS DE LICITACIÓN GET =====


@app.route('/api/licitaciones/<int:licitacion_id>/propuestas', methods=['GET'])
def get_propuestas_licitacion(licitacion_id):
    connection = get_connection()
    if not connection:
        return jsonify([]), 200
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT NOMBRE, MONTO_TOTAL, MARGEN_PORCENTAJE, CUMPLIMIENTO_PORCENTAJE, ESTADO
            FROM PROPUESTA
            WHERE CVE_LICITACION = :id
            ORDER BY NOMBRE
        """, {'id': licitacion_id})
        result = []
        for row in cursor.fetchall():
            result.append({
                'NOMBRE': lob_to_string(row[0]),
                'MONTO_TOTAL': float(row[1]) if row[1] else 0,
                'MARGEN_PORCENTAJE': float(row[2]) if row[2] else 0,
                'CUMPLIMIENTO_PORCENTAJE': float(row[3]) if row[3] else 0,
                'ESTADO': lob_to_string(row[4]) if row[4] else 'borrador'
            })
        return jsonify(result), 200
    except Exception as e:
        print(f"⚠️ Error: {e}")
        return jsonify([]), 200
    finally:
        cursor.close()
        connection.close()


# ===== PROPUESTAS GET (LISTADO) =====


@app.route('/api/propuestas', methods=['GET'])
def get_propuestas():
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar'}), 500
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT CVE_PROPUESTA, NOMBRE, CVE_LICITACION, MONTO_TOTAL,
            MARGEN_PORCENTAJE, CUMPLIMIENTO_PORCENTAJE, PROBABILIDAD_PORCENTAJE, ESTADO
            FROM PROPUESTA
            ORDER BY NOMBRE
        """)
        result = []
        for row in cursor.fetchall():
            result.append({
                'CVE_PROPUESTA': row[0],
                'NOMBRE': lob_to_string(row[1]),
                'CVE_LICITACION': row[2],
                'MONTO_TOTAL': float(row[3]) if row[3] else 0,
                'MARGEN_PORCENTAJE': float(row[4]) if row[4] else 0,
                'CUMPLIMIENTO_PORCENTAJE': float(row[5]) if row[5] else 0,
                'PROBABILIDAD_PORCENTAJE': float(row[6]) if row[6] else 0,
                'ESTADO': lob_to_string(row[7])
            })
        return jsonify(result), 200
    except Exception as e:
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== CREAR PROPUESTA POST =====


@app.route('/api/propuestas', methods=['POST'])
def create_propuesta():
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar a la BD'}), 500
    try:
        data = request.get_json()
        print(f"📥 Datos recibidos: {data}")
        cursor = connection.cursor()
        
        # Obtener el siguiente CVE_PROPUESTA
        cursor.execute("SELECT MAX(cve_propuesta) FROM PROPUESTA")
        max_cve = cursor.fetchone()[0]
        new_cve = (max_cve or 0) + 1
        
        # Convertir números de forma segura
        try:
            cve_licitacion = int(str(data['cve_licitacion']).strip())
            monto = float(str(data['monto_total']).replace(',', '.').strip())
            margen = float(str(data.get('margen_porcentaje', '0')).replace(',', '.').strip())
            cumplimiento = float(str(data.get('cumplimiento_porcentaje', '0')).replace(',', '.').strip())
            probabilidad = float(str(data.get('probabilidad_porcentaje', '0')).replace(',', '.').strip())
            creada_por = int(str(data.get('creada_por', '1')).strip())
        except (ValueError, TypeError) as ve:
            print(f"❌ Error de conversión: {ve}")
            return jsonify({'error': f'Error al procesar números: {str(ve)}'}), 400
        
        # Validar ESTADO
        estado = str(data.get('estado', 'borrador')).lower().strip()
        if estado not in ['borrador', 'enviada', 'descartada']:
            return jsonify({'error': f'Estado inválido. Debe ser: borrador, enviada, descartada'}), 400
        
        print(f"🔍 DEBUG: CVE={new_cve}, NOMBRE={data['nombre']}, CVE_LIC={cve_licitacion}, MONTO={monto}")
        
        cursor.execute("""
            INSERT INTO PROPUESTA (
            cve_propuesta, nombre, cve_licitacion, monto_total,
            margen_porcentaje, cumplimiento_porcentaje, probabilidad_porcentaje,
            estado, creada_por
            ) VALUES (
            :cve, :nombre, :cve_licitacion, :monto_total,
            :margen, :cumplimiento, :probabilidad, :estado, :creada_por
            )
        """, {
            'cve': int(new_cve),
            'nombre': str(data['nombre']).strip(),
            'cve_licitacion': cve_licitacion,
            'monto_total': monto,
            'margen': margen,
            'cumplimiento': cumplimiento,
            'probabilidad': probabilidad,
            'estado': estado,
            'creada_por': creada_por
        })
        connection.commit()
        print(f"✅ Propuesta creada: CVE={new_cve}, NOMBRE={data['nombre']}")
        return jsonify({
            'mensaje': 'Propuesta creada exitosamente',
            'CVE_PROPUESTA': new_cve,
            'NOMBRE': data['nombre']
        }), 201
    except Exception as e:
        connection.rollback()
        print(f"❌ Error SQL: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== CLIENTES GET =====


@app.route('/api/clientes', methods=['GET'])
def get_clientes():
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar'}), 500
    try:
        cursor = connection.cursor()
        cursor.execute("""
            SELECT CVE_CLIENTE, RFC, RAZON_SOCIAL, ALIAS, SECTOR, TELEFONO, CORREO, ACTIVO
            FROM CLIENTE
            WHERE ACTIVO = 'Y'
            ORDER BY RAZON_SOCIAL
        """)
        result = []
        for row in cursor.fetchall():
            result.append({
                'CVE_CLIENTE': row[0],
                'RFC': lob_to_string(row[1]),
                'RAZON_SOCIAL': lob_to_string(row[2]),
                'ALIAS': lob_to_string(row[3]),
                'SECTOR': lob_to_string(row[4]),
                'TELEFONO': lob_to_string(row[5]),
                'CORREO': lob_to_string(row[6]),
                'ACTIVO': lob_to_string(row[7])
            })
        return jsonify(result), 200
    except Exception as e:
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== CREAR CLIENTE POST =====


@app.route('/api/clientes', methods=['POST'])
def create_cliente():
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar'}), 500
    try:
        data = request.get_json()
        campos_requeridos = ['rfc', 'razon_social', 'sector']
        for campo in campos_requeridos:
            if campo not in data or not data[campo]:
                return jsonify({'error': f'Campo requerido faltante: {campo}'}), 400
        
        cursor = connection.cursor()
        cursor.execute("SELECT MAX(CVE_CLIENTE) FROM CLIENTE")
        max_cve = cursor.fetchone()[0]
        new_cve = (max_cve or 0) + 1
        
        cursor.execute("""
            INSERT INTO CLIENTE (
            CVE_CLIENTE, RFC, RAZON_SOCIAL, ALIAS, SECTOR, TELEFONO, CORREO, ACTIVO
            ) VALUES (
            :cve, :rfc, :razon_social, :alias, :sector, :telefono, :correo, :activo
            )
        """, {
            'cve': new_cve,
            'rfc': data['rfc'],
            'razon_social': data['razon_social'],
            'alias': data.get('alias', data['razon_social'][:30]),
            'sector': data['sector'],
            'telefono': data.get('telefono', None),
            'correo': data.get('correo', None),
            'activo': data.get('activo', 'Y')
        })
        connection.commit()
        return jsonify({
            'mensaje': 'Cliente creado exitosamente',
            'CVE_CLIENTE': new_cve,
            'RFC': data['rfc']
        }), 201
    except oracledb.IntegrityError as e:
        connection.rollback()
        print(f"❌ Error de Integridad: {e}")
        return jsonify({'error': 'El RFC ya existe o hay un error de integridad'}), 400
    except Exception as e:
        connection.rollback()
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        connection.close()


# ===== CONTACTOS GET =====


@app.route('/api/clientes/<int:cliente_id>/contactos', methods=['GET'])
def get_contactos_cliente(cliente_id):
    """Obtener contactos de un cliente"""
    connection = get_connection()
    if not connection:
        return jsonify([]), 200
    cursor = None
    try:
        cursor = connection.cursor()
        
        cursor.execute("""
            SELECT CVE_CONTACTO, NOMBRE, PUESTO, TELEFONO, EMAIL
            FROM CONTACTO_CLIENTE
            WHERE CVE_CLIENTE = :id
            ORDER BY CVE_CONTACTO DESC
        """, {'id': cliente_id})
        
        result = []
        for row in cursor.fetchall():
            result.append({
                'CVE_CONTACTO': row[0],
                'NOMBRE': lob_to_string(row[1]) if row[1] else '',
                'PUESTO': lob_to_string(row[2]) if row[2] else '',
                'TELEFONO': lob_to_string(row[3]) if row[3] else '',
                'EMAIL': lob_to_string(row[4]) if row[4] else ''
            })
        
        print(f"✅ Contactos encontrados: {len(result)}")
        return jsonify(result), 200
        
    except Exception as e:
        print(f"❌ Error en GET contactos: {e}")
        traceback.print_exc()
        return jsonify([]), 200
    finally:
        if cursor:
            cursor.close()
        connection.close()


# ===== CREAR CONTACTO POST =====


@app.route('/api/clientes/<int:cliente_id>/contactos', methods=['POST'])
def create_contacto_cliente(cliente_id):
    """Crear contacto para un cliente"""
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar a la BD'}), 500
    cursor = None
    try:
        data = request.get_json()
        cursor = connection.cursor()
        
        # Generar CVE_CONTACTO único
        new_cve = int(time.time() * 1000) % 999999999 + random.randint(1, 100)
        
        # Verificar que no exista
        intentos = 0
        while intentos < 5:
            cursor.execute("SELECT COUNT(*) FROM CONTACTO_CLIENTE WHERE CVE_CONTACTO = :cve", 
                          {'cve': new_cve})
            if cursor.fetchone()[0] == 0:
                break
            new_cve += 1
            intentos += 1
        
        cursor.execute("""
            INSERT INTO CONTACTO_CLIENTE (
                CVE_CONTACTO, CVE_CLIENTE, NOMBRE, PUESTO, TELEFONO, EMAIL
            ) VALUES (
                :cve, :cve_cliente, :nombre, :puesto, :telefono, :email
            )
        """, {
            'cve': new_cve,
            'cve_cliente': cliente_id,
            'nombre': str(data.get('nombre', ''))[:100],
            'puesto': str(data.get('puesto', ''))[:60],
            'telefono': str(data.get('telefono', ''))[:20],
            'email': str(data.get('email', ''))[:100]
        })
        connection.commit()
        print(f"✅ Contacto creado: CVE={new_cve}")
        return jsonify({'mensaje': 'Contacto creado exitosamente', 'CVE_CONTACTO': new_cve}), 201
    except Exception as e:
        connection.rollback()
        print(f"❌ Error: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        connection.close()


# ===== ELIMINAR CONTACTO DELETE =====


@app.route('/api/clientes/<int:cliente_id>/contactos/<int:contacto_id>', methods=['DELETE'])
def delete_contacto_cliente(cliente_id, contacto_id):
    """Eliminar contacto de un cliente"""
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar a la BD'}), 500
    cursor = None
    try:
        cursor = connection.cursor()
        
        cursor.execute("""
            DELETE FROM CONTACTO_CLIENTE 
            WHERE CVE_CONTACTO = :contacto_id AND CVE_CLIENTE = :cliente_id
        """, {'contacto_id': contacto_id, 'cliente_id': cliente_id})
        
        connection.commit()
        print(f"✅ Contacto eliminado: {contacto_id}")
        return jsonify({'success': True, 'mensaje': 'Contacto eliminado exitosamente'}), 200
        
    except Exception as e:
        connection.rollback()
        print(f"❌ Error: {e}")
        return jsonify({'error': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        connection.close()


# ===== DIRECCIONES GET =====


@app.route('/api/clientes/<int:cliente_id>/direcciones', methods=['GET'])
def get_direcciones_cliente(cliente_id):
    """Obtener direcciones de un cliente"""
    connection = get_connection()
    if not connection:
        print(f"❌ No se pudo conectar a la BD")
        return jsonify([]), 200
    cursor = None
    try:
        cursor = connection.cursor()
        
        print(f"\n{'='*50}")
        print(f"🔍 BUSCANDO DIRECCIONES")
        print(f"   Cliente ID recibido: {cliente_id}")
        print(f"   Tipo: {type(cliente_id)}")
        print(f"{'='*50}")
        
        # QUERY EXACTO
        query = f"""
            SELECT 
                DC.CVE_DIRECCION, 
                DC.CALLE, 
                DC.NUM_EXT, 
                DC.NUM_INT, 
                DC.COLONIA, 
                DC.CP, 
                DC.CIUDAD, 
                DC.ESTADO, 
                DC.PAIS, 
                DC.TIPO
            FROM DIRECCION_CLIENTE DC
            WHERE DC.CVE_CLIENTE = {cliente_id}
        """
        
        print(f"   Query: {query}")
        cursor.execute(query)
        
        rows = cursor.fetchall()
        print(f"   📊 Filas encontradas: {len(rows)}")
        
        if len(rows) == 0:
            print(f"   ⚠️ No hay direcciones para cliente {cliente_id}")
            print(f"{'='*50}\n")
            return jsonify([]), 200
        
        result = []
        for idx, row in enumerate(rows):
            print(f"\n   Dirección #{idx + 1}:")
            print(f"      CVE: {row[0]}")
            print(f"      CALLE: {row[1]}")
            print(f"      TIPO: {row[9]}")
            
            direccion = {
                'CVE_DIRECCION': int(row[0]) if row[0] else 0,
                'CALLE': str(row[1]).strip() if row[1] else '',
                'NUM_EXT': str(row[2]).strip() if row[2] else '',
                'NUM_INT': str(row[3]).strip() if row[3] else '',
                'COLONIA': str(row[4]).strip() if row[4] else '',
                'CP': str(row[5]).strip() if row[5] else '',
                'CIUDAD': str(row[6]).strip() if row[6] else '',
                'ESTADO': str(row[7]).strip() if row[7] else '',
                'PAIS': str(row[8]).strip() if row[8] else 'México',
                'TIPO': str(row[9]).strip() if row[9] else ''
            }
            result.append(direccion)
        
        print(f"\n   ✅ Total retornado: {len(result)}")
        print(f"{'='*50}\n")
        
        return jsonify(result), 200
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
        print(f"{'='*50}\n")
        return jsonify([]), 200
    finally:
        if cursor:
            cursor.close()
        connection.close()



# ===== CREAR DIRECCIÓN POST =====


@app.route('/api/clientes/<int:cliente_id>/direcciones', methods=['POST'])
def create_direccion_cliente(cliente_id):
    """Crear dirección para un cliente"""
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar a la BD'}), 500
    cursor = None
    try:
        data = request.get_json()
        cursor = connection.cursor()
        
        # Generar CVE_DIRECCION único
        new_cve = int(time.time() * 1000) % 999999999 + random.randint(1, 100)
        
        # Verificar que no exista
        intentos = 0
        while intentos < 5:
            cursor.execute("SELECT COUNT(*) FROM DIRECCION_CLIENTE WHERE CVE_DIRECCION = :cve", 
                          {'cve': new_cve})
            if cursor.fetchone()[0] == 0:
                break
            new_cve += 1
            intentos += 1
        
        # Preparar datos
        calle = str(data.get('calle', ''))[:200]
        numero = str(data.get('numero', ''))[:20]
        numero_int = str(data.get('numero_int', ''))[:20]
        colonia = str(data.get('colonia', ''))[:100]
        cp = str(data.get('cp', ''))[:10]
        ciudad = str(data.get('ciudad', ''))[:100]
        estado = str(data.get('estado', ''))[:100]
        tipo = str(data.get('tipo', 'fiscal')).lower()[:20]
        
        print(f"📤 Creando dirección:")
        print(f"   CVE: {new_cve}")
        print(f"   Cliente: {cliente_id}")
        print(f"   Calle: {calle}")
        print(f"   Tipo: {tipo}")
        
        cursor.execute("""
            INSERT INTO DIRECCION_CLIENTE (
                CVE_DIRECCION, CVE_CLIENTE, CALLE, NUM_EXT, NUM_INT, 
                COLONIA, CP, CIUDAD, ESTADO, PAIS, TIPO
            ) VALUES (
                :cve, :cve_cliente, :calle, :num_ext, :num_int,
                :colonia, :cp, :ciudad, :estado, :pais, :tipo
            )
        """, {
            'cve': new_cve,
            'cve_cliente': cliente_id,
            'calle': calle,
            'num_ext': numero,
            'num_int': numero_int,
            'colonia': colonia,
            'cp': cp,
            'ciudad': ciudad,
            'estado': estado,
            'pais': 'México',
            'tipo': tipo
        })
        
        connection.commit()
        print(f"✅ Dirección creada exitosamente: CVE={new_cve}")
        return jsonify({'mensaje': 'Dirección creada exitosamente', 'CVE_DIRECCION': new_cve}), 201
        
    except Exception as e:
        connection.rollback()
        print(f"❌ Error en POST dirección: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        connection.close()


# ===== ELIMINAR DIRECCIÓN DELETE =====


@app.route('/api/clientes/<int:cliente_id>/direcciones/<int:direccion_id>', methods=['DELETE'])
def delete_direccion_cliente(cliente_id, direccion_id):
    """Eliminar dirección de un cliente"""
    connection = get_connection()
    if not connection:
        return jsonify({'error': 'No se pudo conectar a la BD'}), 500
    cursor = None
    try:
        cursor = connection.cursor()
        
        print(f"🗑️ Eliminando dirección {direccion_id} del cliente {cliente_id}")
        
        cursor.execute("""
            DELETE FROM DIRECCION_CLIENTE 
            WHERE CVE_DIRECCION = :direccion_id AND CVE_CLIENTE = :cliente_id
        """, {'direccion_id': direccion_id, 'cliente_id': cliente_id})
        
        connection.commit()
        print(f"✅ Dirección eliminada exitosamente")
        return jsonify({'success': True, 'mensaje': 'Dirección eliminada exitosamente'}), 200
        
    except Exception as e:
        connection.rollback()
        print(f"❌ Error: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        connection.close()


# ===== HEALTH CHECK =====


@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok'}), 200


if __name__ == '__main__':
    print("🚀 Iniciando Flask con endpoints completos...")
    print("📡 Conectando a BD: 200.13.89.10:1521/pdbcib.lci.ulsa.mx")
    print("✅ Endpoints disponibles:")
    print("   POST /api/login - Login")
    print("   POST /api/registro - Registrar usuario")
    print("   GET/POST /api/licitaciones - Licitaciones")
    print("   GET/POST /api/propuestas - Propuestas")
    print("   GET/POST /api/clientes - Clientes")
    print("   GET/POST /api/clientes/<id>/contactos - Contactos")
    print("   GET/POST /api/clientes/<id>/direcciones - Direcciones")
    app.run(debug=True, port=5000, host='127.0.0.1')
