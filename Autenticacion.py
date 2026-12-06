import hashlib
import hmac
import json
import os
import threading

ARCHIVO_USUARIOS = "usuarios.json"
_lock_archivo = threading.Lock()


def _cargar_usuarios():
    """Lee el diccionario de usuarios desde usuarios.json."""
    if not os.path.exists(ARCHIVO_USUARIOS):
        return {}
    try:
        with open(ARCHIVO_USUARIOS, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _guardar_usuarios(usuarios):
    """Guarda el diccionario de usuarios en usuarios.json."""
    with open(ARCHIVO_USUARIOS, "w", encoding="utf-8") as f:
        json.dump(usuarios, f, indent=4)


def _generar_hash(sal_hex, contrasena):
    """Calcula SHA-256(sal + contraseña) y lo devuelve en hexadecimal."""
    sal_bytes = bytes.fromhex(sal_hex)
    datos = sal_bytes + contrasena.encode("utf-8")
    return hashlib.sha256(datos).hexdigest()


def registrar_usuario(nombre, contrasena):
    """
    Registra un nuevo usuario guardando su sal y hash SHA-256 en usuarios.json.
    Retorna True si se registró con éxito, False si el usuario ya existe.
    """
    with _lock_archivo:
        usuarios = _cargar_usuarios()
        if nombre in usuarios:
            return False

        sal_hex = os.urandom(16).hex()
        hash_hex = _generar_hash(sal_hex, contrasena)

        usuarios[nombre] = {
            "sal": sal_hex,
            "hash": hash_hex
        }
        _guardar_usuarios(usuarios)
        return True


def verificar_credenciales(nombre, contrasena):
    """
    Verifica si el usuario existe y la contraseña coincide con el hash guardado.
    Retorna True si es válido, False en caso contrario.
    """
    with _lock_archivo:
        usuarios = _cargar_usuarios()
        datos_usuario = usuarios.get(nombre)

    if not datos_usuario:
        return False

    hash_calculado = _generar_hash(datos_usuario["sal"], contrasena)
    return hmac.compare_digest(hash_calculado, datos_usuario["hash"])
