#!/bin/bash
# Start Ollama server in background, pull model, then keep running
ollama serve &
OLLAMA_PID=$!

sleep 5

echo "Pulling model ${OLLAMA_MODEL:-qwen2.5:3b}..."
ollama pull "${OLLAMA_MODEL:-qwen2.5:3b}"
echo "Model ready."

wait $OLLAMA_PID
