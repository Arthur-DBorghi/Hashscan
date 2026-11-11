# Ponto de entrada usado pelo PyInstaller para gerar hashscan-agente.exe
import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()  # sem isso, cada processo do scan abriria outra janela
    from hashscan.agent.gui import main

    main()
