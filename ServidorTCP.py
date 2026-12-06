import socket
import threading
from datetime import datetime
from Usuario import Usuario
from Cifrado import (enviar_bytes, recibir_bytes, 
                     generar_llaves, llave_a_bytes, 
                     bytes_a_llave, enviar_cifrado, recibir_cifrado)


class ServidorTCP:
    """
        Clase para el modulo de servidorTCP
    """
    def __init__(self, host, puerto):
        """
            Constructor de la clase con el host y el puerto
        """
        
        self.host = host
        self.puerto = puerto
        self.servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.usuarios = []
        self.ejecutando = True
        self.llave_privada, self.llave_publica = generar_llaves()

    def iniciar(self):
        """
            Inicializamos el servidorTCP
        """
        self.servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.servidor.bind((self.host, self.puerto))
        self.servidor.listen(5)
        self.servidor.settimeout(1.0)

        print(f"Servidor TCP escuchando en {self.host}:{self.puerto}")

        print("Presiona Ctrl+C para volver al menú principal.")



        try:
            while self.ejecutando:
                
                try:
                    conexion, direccion = self.servidor.accept()

                    # Crear hilo correctamente
                    hilo = threading.Thread(
                        target=self.registrar_cliente,
                        args=(conexion, direccion)
                    )

                    hilo.daemon = True
                    hilo.start()
                except socket.timeout:
                    continue
        except KeyboardInterrupt:
            print("\n[TCP] detenido.")
            
        finally:
            self.detener()

    def registrar_cliente(self, conexion, direccion):
        """
            Inicializa la conexión con el cliente.
        """
        
        #intercambio de llaves
        enviar_bytes(conexion, llave_a_bytes(self.llave_publica))
        datos = recibir_bytes(conexion)
        if datos is None:
            conexion.close()
            return
        llave_cliente = bytes_a_llave(datos)

        if len(self.usuarios) >= 5:
            enviar_cifrado(conexion, "Servidor lleno (máximo 5 usuarios).", llave_cliente)
            conexion.close()
            return

        enviar_cifrado(conexion, "Ingrese su nombre de usuario: ", llave_cliente)
        nombre = (recibir_cifrado(conexion, self.llave_privada) or "").strip()


        # Validar nombre vacío
        if not nombre:
            conexion.close()
            return

        for usuario in self.usuarios:
            if usuario.nombre == nombre:
                enviar_cifrado(conexion, "Nombre ya en uso.", llave_cliente)
                conexion.close()
                return

        nuevo_usuario = Usuario(nombre, conexion, direccion, llave_cliente)
        self.usuarios.append(nuevo_usuario)

        enviar_cifrado(conexion, "Bienvenido al chat TCP.", llave_cliente)

        self.publico(f"{nombre} se ha unido al chat.", None)

        while True:
            try:
                mensaje = recibir_cifrado(conexion, self.llave_privada)

                if not mensaje:
                    break

                if mensaje == "/salir":
                    break

                if mensaje.startswith("/privado"):
                    partes = mensaje.split(" ", 2)

                    if len(partes) < 3:
                        enviar_cifrado(conexion, "Formato: /privado usuario mensaje", llave_cliente)
                        continue

                    destinatario = partes[1]
                    contenido = partes[2]

                    self.enviar_privado(nombre, destinatario, contenido)

                else:
                    self.publico(mensaje, nombre)

            except:
                break

        self.desconectar_usuario(nombre)

    def publico(self, mensaje, remitente):
        """
            Encargado de manejar el mensaje público
        """
        
        fecha = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

        if remitente:
            mensaje_final = f"[{fecha}] {remitente}: {mensaje}"
        else:
            mensaje_final = f"[{fecha}] {mensaje}"

        print(mensaje_final)

        for usuario in self.usuarios:
            try:
                enviar_cifrado(usuario.conexion, mensaje_final, usuario.llave_publica)
            except:
                pass

    def enviar_privado(self, remitente, destinatario, mensaje):
        """
            Encargado de envar lo mensajes privados.
        """
        
        fecha = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

        for usuario in self.usuarios:
            if usuario.nombre == destinatario:
                mensaje_final = f"[PRIVADO][{fecha}] {remitente}: {mensaje}"
                enviar_cifrado(usuario.conexion, mensaje_final, usuario.llave_publica)
                return

    def desconectar_usuario(self, nombre):
        """
            Finaliza la conexión con el usuario dado
        """
        
        for i in range(len(self.usuarios)):
            if self.usuarios[i].nombre == nombre:
                self.usuarios[i].conexion.close()
                del self.usuarios[i]
                self.publico(f"{nombre} salió del chat.", None)
                break
        
    def detener(self):
            self.ejecutando = False
            for u in self.usuarios:
                u.conexion.close()
            self.servidor.close()
            print("[TCP] Socket cerrado.")    
            
if __name__ == "__main__":
    try:
        servidor = ServidorTCP("127.0.0.1", 5000)
        servidor.iniciar()
    except KeyboardInterrupt:
        print("\nServidor TCP detenido.")
        