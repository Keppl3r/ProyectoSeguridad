import socket
import threading
from datetime import datetime
from Usuario import Usuario
from Cifrado import (enviar_bytes, recibir_bytes, 
                     generar_llaves, llave_a_bytes, 
                     bytes_a_llave, enviar_cifrado, recibir_cifrado)
from Autenticacion import registrar_usuario, verificar_credenciales
from Validacion import sanitizar, validar_usuario, validar_contrasena, validar_mensaje
from Bitacora import configurar_bitacora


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
        self.lock = threading.Lock()  # evita choques entre hilos con la lista de usuarios
        self.bitacora = configurar_bitacora()

    def iniciar(self):
        """
            Inicializamos el servidorTCP
        """
        self.servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.servidor.bind((self.host, self.puerto))
        self.servidor.listen(5)
        self.servidor.settimeout(1.0)

        print(f"Servidor TCP escuchando en {self.host}:{self.puerto}")
        self.bitacora.info(f"Servidor iniciado | - | {self.host}:{self.puerto}")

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
        
        ip = f"{direccion[0]}:{direccion[1]}"
        self.bitacora.info(f"Conexión entrante | - | {ip}")

        #intercambio de llaves
        try:
            enviar_bytes(conexion, llave_a_bytes(self.llave_publica))
            datos = recibir_bytes(conexion)
            if datos is None:
                conexion.close()
                return
            llave_cliente = bytes_a_llave(datos)
        except Exception:
            self.bitacora.error(f"Llave pública inválida | - | {ip}")
            conexion.close()
            return

        # validar maximo 5 conectados al entrar
        with self.lock:
            if len(self.usuarios) >= 5:
                self.bitacora.warning(f"Rechazado por límite de 5 | - | {ip}")
                enviar_cifrado(conexion, "Servidor lleno (máximo 5 usuarios).", llave_cliente)
                conexion.close()
                return

        enviar_cifrado(conexion, "OK_CONEXION", llave_cliente)

        # Autenticación y Validación 
        nombre = None
        while True:
            try:
                solicitud = recibir_cifrado(conexion, self.llave_privada)
            except Exception:
                self.bitacora.error(f"No se pudo descifrar la solicitud | - | {ip}")
                conexion.close()
                return

            if not solicitud:
                conexion.close()
                return

            solicitud = sanitizar(solicitud)
            partes = solicitud.split(" ")

            if len(partes) != 3 or partes[0] not in ("/registro", "/login"):
                self.bitacora.warning(f"Solicitud no válida | - | {ip}")
                enviar_cifrado(conexion, "ERROR: Solicitud no válida.", llave_cliente)
                continue

            comando, usuario_in, pass_in = partes[0], partes[1], partes[2]

            valido_u, msg_u = validar_usuario(usuario_in)
            valido_p, msg_p = validar_contrasena(pass_in)
            if not valido_u or not valido_p:
                self.bitacora.warning(f"Entrada rechazada en validación | {usuario_in} | {ip}")
                detalle = msg_u if not valido_u else msg_p
                enviar_cifrado(conexion, f"ERROR: {detalle}", llave_cliente)
                continue

            if comando == "/registro":
                if registrar_usuario(usuario_in, pass_in):
                    self.bitacora.info(f"Registro aceptado | {usuario_in} | {ip}")
                    enviar_cifrado(conexion, "OK: Registro exitoso. Ahora inicia sesión.", llave_cliente)
                else:
                    self.bitacora.warning(f"Registro rechazado, el usuario ya existe | {usuario_in} | {ip}")
                    enviar_cifrado(conexion, "ERROR: No se pudo completar el registro.", llave_cliente)

            elif comando == "/login":
                if not verificar_credenciales(usuario_in, pass_in):
                    self.bitacora.warning(f"Login fallido | {usuario_in} | {ip}")
                    enviar_cifrado(conexion, "ERROR: Credenciales inválidas.", llave_cliente)
                    continue

                # volver a checar el limite antes de meter al usuario
                with self.lock:
                    if len(self.usuarios) >= 5:
                        self.bitacora.warning(f"Rechazado por límite de 5 | {usuario_in} | {ip}")
                        enviar_cifrado(conexion, "Servidor lleno (máximo 5 usuarios).", llave_cliente)
                        conexion.close()
                        return

                    if any(u.nombre == usuario_in for u in self.usuarios):
                        self.bitacora.warning(f"Sesión duplicada | {usuario_in} | {ip}")
                        enviar_cifrado(conexion, "ERROR: El usuario ya tiene una sesión activa.", llave_cliente)
                        continue

                    nombre = usuario_in
                    nuevo_usuario = Usuario(nombre, conexion, direccion, llave_cliente)
                    self.usuarios.append(nuevo_usuario)

                self.bitacora.info(f"Login correcto | {nombre} | {ip}")
                enviar_cifrado(conexion, "OK: Bienvenido al chat TCP.", llave_cliente)
                break


        self.publico(f"{nombre} se ha unido al chat.", None)

        while True:
            try:
                mensaje = recibir_cifrado(conexion, self.llave_privada)

                if not mensaje:
                    break

                if mensaje == "/salir":
                    break
                
                # Validar y sanitizar mensajes
                valido_m, msg_m = validar_mensaje(mensaje)
                if not valido_m:
                    self.bitacora.warning(f"Mensaje rechazado en validación | {nombre} | {ip}")
                    enviar_cifrado(conexion, f"ERROR: {msg_m}", llave_cliente)
                    continue

                mensaje = sanitizar(mensaje)
                if not mensaje:
                    continue
                
                if mensaje.startswith("/privado"):
                    partes = mensaje.split(" ", 2)

                    if len(partes) < 3 or not partes[2].strip():
                        enviar_cifrado(conexion, "Formato: /privado usuario mensaje", llave_cliente)
                        continue

                    destinatario = partes[1]
                    contenido = partes[2]

                    self.bitacora.info(f"Mensaje privado para {destinatario} | {nombre} | {ip}")
                    self.enviar_privado(nombre, destinatario, contenido)

                else:
                    self.bitacora.info(f"Mensaje público | {nombre} | {ip}")
                    self.publico(mensaje, nombre)

            except:
                self.bitacora.error(f"Error en la conexión | {nombre} | {ip}")
                break

        self.bitacora.info(f"Desconexión | {nombre} | {ip}")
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

        with self.lock:
            usuarios_copia = list(self.usuarios)

        for usuario in usuarios_copia:
            try:
                enviar_cifrado(usuario.conexion, mensaje_final, usuario.llave_publica)
            except:
                pass

    def enviar_privado(self, remitente, destinatario, mensaje):
        """
            Encargado de envar lo mensajes privados.
        """
        
        fecha = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
        usuario_dest = None
        usuario_rem = None

        # buscar remitente y destinatario en la lista activa
        with self.lock:
            for usuario in self.usuarios:
                if usuario.nombre == destinatario:
                    usuario_dest = usuario
                if usuario.nombre == remitente:
                    usuario_rem = usuario

        if usuario_dest is None:
            if usuario_rem:
                aviso = "ERROR: El usuario destinatario no está conectado."
                try:
                    enviar_cifrado(usuario_rem.conexion, aviso, usuario_rem.llave_publica)
                except:
                    pass
            return

        mensaje_dest = f"[PRIVADO][{fecha}] {remitente}: {mensaje}"
        try:
            enviar_cifrado(usuario_dest.conexion, mensaje_dest, usuario_dest.llave_publica)
        except:
            pass

        # mandar copia de confirmacion al que envio el privado
        if usuario_rem and usuario_rem.nombre != usuario_dest.nombre:
            mensaje_rem = f"[PRIVADO para {destinatario}][{fecha}] {remitente}: {mensaje}"
            try:
                enviar_cifrado(usuario_rem.conexion, mensaje_rem, usuario_rem.llave_publica)
            except:
                pass

    def desconectar_usuario(self, nombre):
        """
            Finaliza la conexión con el usuario dado
        """
        
        desconectado = False
        # quitar al usuario para liberar su lugar
        with self.lock:
            for i in range(len(self.usuarios)):
                if self.usuarios[i].nombre == nombre:
                    try:
                        self.usuarios[i].conexion.close()
                    except:
                        pass
                    del self.usuarios[i]
                    desconectado = True
                    break

        if desconectado:
            self.publico(f"{nombre} salió del chat.", None)
        
    def detener(self):
        self.ejecutando = False
        with self.lock:
            for u in self.usuarios:
                try:
                    u.conexion.close()
                except:
                    pass
            self.usuarios.clear()
        self.servidor.close()
        self.bitacora.info(f"Servidor detenido | - | {self.host}:{self.puerto}")
        print("[TCP] Socket cerrado.")    
            
if __name__ == "__main__":
    try:
        servidor = ServidorTCP("127.0.0.1", 5000)
        servidor.iniciar()
    except KeyboardInterrupt:
        print("\nServidor TCP detenido.")