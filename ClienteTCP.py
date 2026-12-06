import socket
import threading
from Cifrado import (enviar_bytes, recibir_bytes, 
                     generar_llaves, llave_a_bytes, 
                     bytes_a_llave, enviar_cifrado, recibir_cifrado)


HOST = "127.0.0.1"
PUERTO_TCP = 5000


def recibir_mensajes(s, llave_privada):
    while True:
        try:
            data = recibir_cifrado(s, llave_privada)
            if not data:
                print("\n El servidor se cerró.")
                break
            print(data)
        except ConnectionResetError:
            print("\nSe perdió la conexión con el servidor TCP.")
            break
        except Exception as e:
            print(f"\n[!] Error al recibir mensaje: {e}")
            break 

print("Chat TCP")
llave_privada, llave_publica = generar_llaves()
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    s.connect((HOST, PUERTO_TCP))
except ConnectionRefusedError:
    print("Error: El servidor no está encendido o rechazó la conexión.")
    exit()
except Exception as e:
    print(f"Error inesperado al conectar: {e}")
    exit()


try:
    # Intercambio de llaves
    llave_servidor = bytes_a_llave(recibir_bytes(s))
    enviar_bytes(s, llave_a_bytes(llave_publica))

    print(recibir_cifrado(s, llave_privada), end="")
    nombre = input()
    enviar_cifrado(s, nombre, llave_servidor)

    resp = recibir_cifrado(s, llave_privada) or ""
except Exception as e:
    print(f"Error al registrar el usuario: {e}")
    s.close()
    exit()

if "uso" in resp or "lleno" in resp:
    print(resp)
    s.close()
    exit()

print(resp)

hilo = threading.Thread(target=recibir_mensajes, args=(s, llave_privada))
hilo.daemon = True
hilo.start()

print("Comandos: /privado, /salir\n")

while True:
    try:
        texto = input()

        if not texto:
            continue

        if texto == "/salir":
            print("Desconectando")
            s.close()
            break

        enviar_cifrado(s, texto, llave_servidor)

    except KeyboardInterrupt:
        print("\nSaliendo")
        s.close()
        break
    except Exception as e:
        print(f"Error al enviar: {e}")
        s.close()
        break