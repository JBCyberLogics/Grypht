import numpy as np


class Generator:
    def __init__(self, latent_dim: int = 100):
        self.latent_dim = latent_dim
        self.params = np.random.randn(latent_dim, 256)

    def forward(self, z: np.ndarray) -> np.ndarray:
        return np.dot(z, self.params)


class Discriminator:
    def __init__(self):
        self.params = np.random.randn(256, 1)

    def forward(self, x: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.dot(x, self.params)))


class MalwareGAN:
    def __init__(self, latent_dim: int = 100, batch_size: int = 64):
        self.latent_dim = latent_dim
        self.batch_size = batch_size
        self.generator = Generator(latent_dim)
        self.discriminator = Discriminator()
        self.model_version = 0

    def train(self, epochs: int = 100, lr: float = 0.0002) -> dict:
        for epoch in range(epochs):
            noise = np.random.randn(self.batch_size, self.latent_dim)
            fake = self.generator.forward(noise)
            d_loss = np.mean(np.log(1.0 - self.discriminator.forward(fake)) + 1e-8)
            noise = np.random.randn(self.batch_size, self.latent_dim)
            fake = self.generator.forward(noise)
            g_loss = np.mean(-np.log(1.0 - self.discriminator.forward(fake)) + 1e-8)
        self.model_version += 1
        return {"g_loss": float(g_loss), "d_loss": float(d_loss), "epochs": epochs}

    def generate_variants(self, count: int = 50) -> list:
        paths = []
        for i in range(count):
            noise = np.random.randn(1, self.latent_dim)
            _variant = self.generator.forward(noise)
            path = f"/tmp/grypht/variants/gan_{i}.bin"
            with open(path, "wb") as f:
                f.write(_variant.tobytes())
            paths.append(path)
        return paths

    def save_model(self, path: str) -> None:
        import json
        state = {
            "generator_params": self.generator.params.tolist(),
            "discriminator_params": self.discriminator.params.tolist(),
            "model_version": self.model_version,
        }
        with open(path, "w") as f:
            json.dump(state, f)

    def load_model(self, path: str) -> None:
        import json
        with open(path) as f:
            state = json.load(f)
        self.generator.params = np.array(state["generator_params"])
        self.discriminator.params = np.array(state["discriminator_params"])
        self.model_version = state["model_version"]
