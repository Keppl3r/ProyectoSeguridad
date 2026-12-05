import sys
from ServidorTCP import ServidorTCP



def menu():
    """
        Menú con las opciones a elegir de modo del servidor
    """
    
    print("\n--- PANEL DE CONTROL DEL SERVIDOR ---")
    print("1. Iniciar Servidor TCP")
    print("3. Salir")
    return input("Seleccione una opción: ")

def ejecutar_servidor():
    """
        Ejecuta El tipo de servidor elegido
    """
    
    HOST = "127.0.0.1"
    PUERTO_TCP = 5000
    PUERTO_UDP = 5001

    while True:
        opcion = menu()

        if opcion == "1":
            print(f"\n[SISTEMA] Cambiando a TCP en {HOST}:{PUERTO_TCP}...")
            try:
                servidor = ServidorTCP(host=HOST, puerto=PUERTO_TCP)
                servidor.servidor.settimeout(1.0)
                servidor.iniciar() 
            except KeyboardInterrupt:
                print("\n[SISTEMA] Servidor TCP detenido manualmente.")
            except Exception as e:
                print(f"[ERROR TCP] {e}")

        elif opcion == "3":
            print("Saliendo del sistema...")
            sys.exit()
        else:
            print("Opción no válida.")

    


if __name__ == "__main__":
    ejecutar_servidor()
    
    
