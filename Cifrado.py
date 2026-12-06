"""
   struct convierte valores a bytes con un formato fijo,
"""
import struct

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


def enviar_cifrado(socket, texto, llave_publica_destino):
    """
        Envía un texto. (Por ahora sin cifrar).
    """

    enviar_bytes(socket, texto.encode())


def recibir_cifrado(socket, llave_privada):
    """
        Recibe un texto. (Por ahora sin cifrar).
        Regresa None si la conexión se cerró.
    """

    datos = recibir_bytes(socket)
    if datos is None:
        return None
    return datos.decode()