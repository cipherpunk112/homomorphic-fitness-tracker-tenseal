"""Only this adapter makes requests from the trusted app to the cloud."""
from uuid import UUID

import httpx
from fastapi import HTTPException
from pydantic import ValidationError

from common.protocol import EncryptedWeek, PublicKey, SignedUpload, encode


class Cloud:
    def __init__(self, http, service_token: str):
        self.http = http
        self.headers = {"Authorization": f"Bearer {service_token}"}

    def request(self, method: str, path: str, **kwargs):
        try:
            response = self.http.request(method, path, headers=self.headers, **kwargs)
        except httpx.HTTPError as error:
            raise HTTPException(503, "Cloud server unavailable. Try again shortly") from error
        if response.status_code == 409:
            raise HTTPException(409, "Date already recorded or key changed. Refresh before retrying")
        if not response.is_success:
            raise HTTPException(502, "Cloud server rejected the encrypted request")
        return response

    def publish_key(self, user_id: UUID, row) -> None:
        key = PublicKey(
            version=row["version"], context=encode(row["public_context"]),
            signing_public_key=encode(row["signing_public_key"]),
        )
        self.request("PUT", f"/v1/users/{user_id}/keys", json=key.model_dump(mode="json"))

    def upload(self, user_id: UUID, upload: SignedUpload) -> None:
        self.request("POST", f"/v1/users/{user_id}/steps", json=upload.model_dump(mode="json"))

    def weekly(self, user_id: UUID, week_start) -> EncryptedWeek:
        response = self.request("GET", f"/v1/users/{user_id}/weekly/{week_start.isoformat()}")
        try:
            return EncryptedWeek.model_validate_json(response.content)
        except ValidationError as error:
            raise HTTPException(502, "Cloud returned an invalid weekly result") from error
