import logging

ARCHIVO_BITACORA = "bitacora.log"


def configurar_bitacora():
    """
        Configura la bitácora del servidor en bitacora.log.
        Cada línea queda como: fecha y hora | nivel | evento | usuario | IP
    """

    bitacora = logging.getLogger("bitacora")

    if not bitacora.handlers:
        manejador = logging.FileHandler(ARCHIVO_BITACORA, encoding="utf-8")
        manejador.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%d/%m/%Y %H:%M:%S"
        ))
        bitacora.addHandler(manejador)
        bitacora.setLevel(logging.INFO)

    return bitacora