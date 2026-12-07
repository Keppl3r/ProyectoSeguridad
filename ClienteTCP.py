import socket
import threading
from Cifrado import (enviar_bytes, recibir_bytes, 
                     generar_llaves, llave_a_bytes, 
                     bytes_a_llave, enviar_cifrado, recibir_cifrado)
from Validacion import sanitizar, validar_usuario, validar_contrasena, validar_mensaje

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

    # revisar si hay cupo antes del login
    estado_inicial = recibir_cifrado(s, llave_privada)
    if not estado_inicial:
        print("El servidor cerró la conexión.")
        s.close()
        exit()

    if "Servidor lleno" in estado_inicial:
        print(estado_inicial)
        s.close()
        exit()

    # Menú de Autenticación y Validación
    while True:
        print("\n--- AUTENTICACIÓN ---")
        print("1. Registrarse")
        print("2. Iniciar sesión")
        print("3. Salir")
        opcion = input("Seleccione una opción: ").strip()

        if opcion == "3":
            print("Saliendo...")
            s.close()
            exit()

        if opcion not in ("1", "2"):
            print("Opción no válida.")
            continue

        usuario = sanitizar(input("Usuario: "))
        contrasena = input("Contraseña: ")

        valido_u, msg_u = validar_usuario(usuario)
        if not valido_u:
            print(f"[!] {msg_u}")
            continue

        valido_p, msg_p = validar_contrasena(contrasena)
        if not valido_p:
            print(f"[!] {msg_p}")
            continue

        comando = "/registro" if opcion == "1" else "/login"
        enviar_cifrado(s, f"{comando} {usuario} {contrasena}", llave_servidor)

        resp = recibir_cifrado(s, llave_privada)
        if not resp:
            print("El servidor cerró la conexión.")
            s.close()
            exit()

        if "Servidor lleno" in resp:
            print(resp)
            s.close()
            exit()

        print(resp)
        if resp.startswith("OK:") and opcion == "2":
            break
except Exception as e:
    print(f"Error en la autenticación: {e}")
    s.close()
    exit()

hilo = threading.Thread(target=recibir_mensajes, args=(s, llave_privada))
hilo.daemon = True
hilo.start()

print("Comandos: /privado usuario mensaje, /salir\n")

while True:
    try:
        texto = input()

        if not texto:
            continue

        if texto == "/salir":
            print("Desconectando")
            s.close()
            break

        # Validar y sanitizar antes de enviar
        valido_m, msg_m = validar_mensaje(texto)
        if not valido_m:
            print(f"[!] {msg_m}")
            continue

        texto = sanitizar(texto)
        if not texto:
            continue

        enviar_cifrado(s, texto, llave_servidor)

    except KeyboardInterrupt:
        print("\nSaliendo")
        s.close()
        break
    except Exception as e:
        print(f"Error al enviar: {e}")
        s.close()
        break