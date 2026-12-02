# Model artifact storage
Do not commit `.joblib`, `.pkl`, `.pt`, `.onnx`, model weights, or raw dataset files without permissions. Provide model files out of band and place vetted copies in a dedicated ignored directory. `registry/model_bundle.template.json` deliberately cannot be deployed. See `docs/research/MODEL_ONBOARDING.md`.
