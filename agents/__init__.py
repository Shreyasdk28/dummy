def __init__(self, model_name=None):
    self.model_name = model_name or os.getenv("OLLAMA_MODEL", "llama3")
    self.base_url = os.getenv("OLLAMA_API_URL", "http://localhost:11434")
    print(f"Ollama model: {self.model_name}, base_url: {self.base_url}")
    self.llm = Ollama(
        model=self.model_name,
        temperature=0,
        base_url=self.base_url
    )