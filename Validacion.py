import re

# Lista blanca: solo letras (incluye ñ y acentos si se desea, o ASCII estricto), números y guion bajo
PATRON_USUARIO = re.compile(r"^[a-zA-Z0-9_]{3,15}$")


def sanitizar(texto):
    """
    Elimina caracteres de control (saltos de línea, retornos de carro, ESC, etc.)
    y recorta espacios en los extremos.
    """
    if not isinstance(texto, str):
        return ""
    # Elimina caracteres de control ASCII (0x00-0x1F y 0x7F)
    limpio = re.sub(r"[\x00-\x1f\x7f]", "", texto)
    return limpio.strip()


def validar_usuario(nombre):
    """
    Valida mediante lista blanca que el usuario tenga entre 3 y 15 caracteres
    alfanuméricos o guion bajo, sin espacios.
    Retorna (bool, str).
    """
    if not isinstance(nombre, str) or not PATRON_USUARIO.match(nombre):
        return False, "El usuario debe tener entre 3 y 15 caracteres (solo letras, números y _)."
    return True, ""


def validar_contrasena(contrasena):
    """
    Valida que la contraseña tenga entre 8 y 64 caracteres y no contenga espacios
    ni caracteres de control.
    Retorna (bool, str).
    """
    if not isinstance(contrasena, str):
        return False, "Formato de contraseña no válido."
    if len(contrasena) < 8 or len(contrasena) > 64:
        return False, "La contraseña debe tener entre 8 y 64 caracteres."
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in contrasena):
        return False, "La contraseña contiene caracteres no permitidos."
    return True, ""


def validar_mensaje(texto):
    """
    Valida que el mensaje no esté vacío y no exceda los 200 bytes en UTF-8
    (margen seguro para cifrado RSA-4096 con OAEP).
    Retorna (bool, str).
    """
    if not isinstance(texto, str) or not texto.strip():
        return False, "El mensaje no puede estar vacío."
    if len(texto.encode("utf-8")) > 200:
        return False, "El mensaje excede el límite de 200 bytes."
    return True, ""
