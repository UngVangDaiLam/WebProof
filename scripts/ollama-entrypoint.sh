#!/bin/bash
# Start Ollama server in background, pull model, then keep running
ollama serve &
OLLAMA_PID=$!

sleep 5

echo "Pulling model ${OLLAMA_MODEL:-gemma2:9b}..."
ollama pull "${OLLAMA_MODEL:-gemma2:9b}"
echo "Model ready."

wait $OLLAMA_PID
