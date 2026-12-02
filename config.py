from dataclasses import dataclass, field
import os

@dataclass(frozen=True)
class PortalConfig:
    fqdn: str
    download_dir: str
    upload_dir: str
    username: str
    password: str

@dataclass(frozen=True)
class IrodsConfig:
    host: str
    port: int
    zone: str
    test_workdir: str
    session_options: dict = field(repr=False)

@dataclass(frozen=True)
class DavrodsConfig:
    fqdn: str
    username: str
    password: str
    test_workdir: str

@dataclass(frozen=True)
class LoadConfig:
    users_per_step: int
    step_duration_seconds: int
    spawn_rate: float
    max_users: int
    max_p95_ms: int
    max_average_ms: int
    no_progress_seconds: int
    min_requests_before_check: int
    consecutive_bad_checks: int
    max_failure_ratio: float
    initial_users: int

@dataclass(frozen=True)
class BenchmarkConfig:
    portal: PortalConfig
    irods: IrodsConfig
    load: LoadConfig
    davrods: DavrodsConfig

    @classmethod
    def from_dict(cls, data):
        return cls(
            portal=PortalConfig(
                fqdn=data["portal"]["fqdn"],
                download_dir=data["portal"]["download_dir"],
                upload_dir=data["portal"]["upload_dir"],
                username=os.getenv(data["portal"]["username_env_var"]),
                password=os.getenv(data["portal"]["password_env_var"]),
            ),
            irods=IrodsConfig(
                host=data["irods"]["host"],
                port=data["irods"]["port"],
                zone=data["irods"]["zone"],
                test_workdir=data["irods"]["test_workdir"],
                session_options=data["irods"]["session-options"],
            ),
            load=LoadConfig(
                users_per_step=int(os.getenv("USERS_PER_STEP", "1")),
                step_duration_seconds=int(os.getenv("STEP_DURATION_SECONDS", "15")),
                spawn_rate=float(os.getenv("SPAWN_RATE", "2")),
                max_users=int(os.getenv("MAX_USERS", "500")),
                no_progress_seconds=int(os.getenv("NO_PROGRESS_SECONDS", "30")),
                min_requests_before_check=int(os.getenv("MIN_REQUESTS_BEFORE_CHECK", "10")),

                consecutive_bad_checks=int(os.getenv("CONSECUTIVE_BAD_CHECKS", "3")),
                initial_users=int(os.getenv("INITIAL_USERS", "60")),
                # max_p95_ms=int(os.getenv("MAX_P95_MS", "5000")),
                max_p95_ms=int(os.getenv("MAX_P95_MS", "30000")),
                # max_average_ms=int(os.getenv("MAX_AVERAGE_MS", "3000")),
                max_average_ms=int(os.getenv("MAX_AVERAGE_MS", "15000")),
                max_failure_ratio=float(os.getenv("MAX_FAILURE_RATIO", "0.05")),
            ),
            davrods=DavrodsConfig(
                fqdn=data["davrods"]["fqdn"],
                username=os.getenv(data["davrods"]["username_env_var"]),
                password=os.getenv(data["davrods"]["password_env_var"]),
                test_workdir=data["davrods"]["test_workdir"],
            )
        )

def initialize_config(raw_config):
    global _config
    _config = BenchmarkConfig.from_dict(raw_config)
    BenchmarkConfig.load = _config.load
    BenchmarkConfig.portal = _config.portal
    BenchmarkConfig.irods = _config.irods
    BenchmarkConfig.davrods = _config.davrods
