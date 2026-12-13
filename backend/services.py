from backend.storage import BusinessStorage
from backend.secops.incident_service import IncidentService

storage = BusinessStorage()
incident_service = IncidentService(storage)
