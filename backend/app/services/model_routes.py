from fastapi import APIRouter

from .model_adapter import model_readiness


router = APIRouter(prefix='/api/v1/models', tags=['hybrid-detection-level4'])


@router.get('/status')
def get_model_status():
    return model_readiness()
