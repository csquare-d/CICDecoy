import logging
from dataclasses import dataclass

from lib.canarytokens.factory import CanaryToken, CanarytokensFactory

logger = logging.getLogger("cicdecoy.canarytokens.provisioner")

TOKEN_TYPE_MAP = {
    "aws_credentials": "aws_keys",
    "aws_keys": "aws_keys",
    "ssh_key": "dns",
    "kubeconfig": "kubeconfig",
    "wireguard": "wireguard",
    "slack_token": "slack_api",
    "mysql_dump": "mysql_dump",
    "api_key": "web_bug",
    "env_file": "web_bug",
    "pdf": "pdf",
    "msword": "msword",
    "msexcel": "msexcel",
    "custom_exe": "custom_exe",
    "dns": "dns",
    "web_bug": "web_bug",
    "cloned_web": "cloned_web",
}


@dataclass
class ProvisionedToken:
    path: str
    token: CanaryToken
    original_content: str
    replaced_content: str


class TokenProvisioner:
    def __init__(self, factory: CanarytokensFactory):
        self._factory = factory

    async def provision(self, decoy_name: str, honeytokens: list[dict]) -> list[ProvisionedToken]:
        provisioned = []

        for ht in honeytokens:
            external_monitor = ht.get("externalMonitor", "")
            if external_monitor != "canarytokens":
                continue

            path = ht.get("path", "")
            token_type_hint = ht.get("tokenType", ht.get("type", "web_bug"))
            original_content = ht.get("content", "")

            canary_type = TOKEN_TYPE_MAP.get(token_type_hint, "web_bug")
            memo = f"{decoy_name}:{path}"

            try:
                token = await self._factory.create_token(
                    token_type=canary_type,
                    memo=memo,
                )
            except Exception as exc:
                logger.error(
                    "Failed to provision canarytoken for %s:%s: %s",
                    decoy_name,
                    path,
                    exc,
                )
                continue

            replaced_content = token.token_value if token.token_value else original_content

            provisioned.append(
                ProvisionedToken(
                    path=path,
                    token=token,
                    original_content=original_content,
                    replaced_content=replaced_content,
                )
            )

            logger.info(
                "Provisioned canarytoken %s (type=%s) for %s:%s",
                token.token_id,
                canary_type,
                decoy_name,
                path,
            )

        return provisioned

    async def deprovision(self, token_ids: list[str]) -> None:
        for tid in token_ids:
            try:
                await self._factory.delete_token(tid)
            except Exception as exc:
                logger.error("Failed to deprovision canarytoken %s: %s", tid, exc)
