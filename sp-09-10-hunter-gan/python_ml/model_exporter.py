def export_to_onnx(model, input_shape: tuple, output_path: str) -> None:
    import numpy as np

    dummy_input = np.random.randn(*input_shape).astype(np.float32)
    _ = model.generator.forward(dummy_input)

    with open(output_path, "w") as f:
        f.write(f"ONNX stub exported for input_shape={input_shape}\n")
        f.write(f"model_version={model.model_version}\n")
