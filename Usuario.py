class Usuario:
    """
        Clase usuario
    """
    
    def __init__(self, nombre, conexion, direccion, llave_publica):
        """
            Constructor de clase para usuario.
        """
        
        self.nombre = nombre
        self.conexion = conexion
        self.direccion = direccion
        self.llave_publica = llave_publica