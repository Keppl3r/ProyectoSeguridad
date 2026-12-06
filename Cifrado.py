"""
   struct convierte valores a bytes con un formato fijo,
"""
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

RELLENO = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None)

def enviar_bytes(socket, datos):
    """
        Envía un encabezado de 4 bytes con la longitud y luego los datos.
        el caracter ! es para que el orden en el que viajan en red los bytes.
        el caracter I guarda la longitud como un entero de 4 bytes
    """

    socket.sendall(struct.pack("!I", len(datos)) + datos)


def recibir_bytes(socket):
    """
        Recibe un mensaje usando el formato que da struct.
        Regresa None si la conexión se cerró.
    """

    encabezado = b""
    while len(encabezado) < 4:
        parte = socket.recv(4 - len(encabezado))
        if not parte:
            return None
        encabezado += parte

    longitud = struct.unpack("!I", encabezado)[0]

    datos = b""
    while len(datos) < longitud:
        parte = socket.recv(longitud - len(datos))
        if not parte:
            return None
        datos += parte

    return datos


def generar_llaves():
    """
        Genera un par de llaves RSA de 4096 bits.
        Regresa (llave_privada, llave_publica).
    """

    llave_privada = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return llave_privada, llave_privada.public_key()


def llave_a_bytes(llave_publica):
    """
        Convierte la llave pública a bytes en formato PEM para enviarla.
    """

    return llave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def bytes_a_llave(datos):
    """
        Convierte los bytes PEM recibidos de vuelta en una llave pública.
    """

    return serialization.load_pem_public_key(datos)


def enviar_cifrado(socket, texto, llave_publica_destino):
    """
        Cifra el texto con la llave pública del destino y lo envía.
    """

    cifrado = llave_publica_destino.encrypt(texto.encode(), RELLENO)
    enviar_bytes(socket, cifrado)


def recibir_cifrado(socket, llave_privada):
    """
        Recibe un texto cifrado y lo descifra con la llave privada propia.
        Regresa None si la conexión se cerró.
    """

    datos = recibir_bytes(socket)
    if datos is None:
        return None
    return llave_privada.decrypt(datos, RELLENO).decode()