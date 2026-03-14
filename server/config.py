# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

"""
SOCP Server Configuration Loader

Loads and validates bootstrap configuration from YAML file.
Implements SOCP §8.1 bootstrap requirements with pinned public keys.
"""

import yaml
import os
import re
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field


@dataclass
class BootstrapServer:
    """Represents a bootstrap peer server with pinned public key"""
    server_id: str
    host: str
    port: int
    pubkey: str
    name: Optional[str] = None

    def addr(self) -> Tuple[str, int]:
        """Return (host, port) tuple for connection"""
        return (self.host, self.port)


@dataclass
class ServerConfig:
    """Complete server configuration"""
    server_id: str
    host: str
    port: int
    name: Optional[str]
    database: str
    # Minimum RSA key size in bits
    min_rsa_bits: int = 4096  
    bootstrap_servers: List[BootstrapServer] = field(default_factory=list)

class ConfigError(Exception):
    """Configuration validation error"""
    pass

def validate_uuid_v4(uuid_str: str) -> bool:
    """
    Validate UUID v4 format per SOCP §5.1

    Format: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
    where y is one of [8, 9, a, b]
    """
    pattern = r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    return bool(re.match(pattern, uuid_str.lower()))


def validate_base64url(data: str) -> bool:
    """
    Validate base64url encoding (no padding per SOCP §4)
    Should contain only [A-Za-z0-9_-] characters
    """
    pattern = r'^[A-Za-z0-9_-]+$'
    return bool(re.match(pattern, data))



def load_config(config_path: str = None) -> ServerConfig:
    """
    Load and validate server configuration from YAML file

    Args:
        config_path: Path to config.yaml (defaults to server/config.yaml)

    Returns:
        ServerConfig object with validated configuration

    Raises:
        ConfigError: If configuration is invalid or missing required fields
        FileNotFoundError: If config file doesn't exist
    """
    if config_path is None:
        # Default to config.yaml in server directory
        script_dir = os.path.dirname(os.path.abspath(__file__))
        config_path = os.path.join(script_dir, "config.yaml")

    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    # Load YAML
    try:
        with open(config_path, 'r') as f:
            data = yaml.safe_load(f)
    except yaml.YAMLError as e:
        raise ConfigError(f"Failed to parse YAML: {e}")

    if not isinstance(data, dict):
        raise ConfigError("Configuration must be a YAML mapping")

    # Validate server section
    if 'server' not in data:
        raise ConfigError("Missing required 'server' section")

    server_data = data['server']
    if not isinstance(server_data, dict):
        raise ConfigError("'server' section must be a mapping")

    # Validate server_id (UUID v4 required)
    server_id = server_data.get('server_id')
    if not server_id:
        raise ConfigError("Missing required field: server.server_id")
    if not isinstance(server_id, str):
        raise ConfigError("server.server_id must be a string")
    if not validate_uuid_v4(server_id):
        raise ConfigError(f"server.server_id must be a valid UUID v4: {server_id}")

    # Validate host and port
    host = server_data.get('host')
    if not host:
        raise ConfigError("Missing required field: server.host")
    if not isinstance(host, str):
        raise ConfigError("server.host must be a string")

    port = server_data.get('port')
    if port is None:
        raise ConfigError("Missing required field: server.port")
    if not isinstance(port, int):
        raise ConfigError("server.port must be an integer")
    if not (1 <= port <= 65535):
        raise ConfigError(f"server.port must be between 1-65535: {port}")

    # Optional name
    name = server_data.get('name')
    if name is not None and not isinstance(name, str):
        raise ConfigError("server.name must be a string")

    # Optional database name (defaults to "chat.db")
    database = server_data.get('database', 'chat.db')
    if not isinstance(database, str):
        raise ConfigError("server.database must be a string")

    # minimum RSA key size (defaults to 4096)
    min_rsa_bits = server_data.get('min_rsa_bits', 4096)
    if not isinstance(min_rsa_bits, int) or min_rsa_bits < 1024:
        raise ConfigError("server.min_rsa_bits must be an integer ≥ 1024")

    # Validate bootstrap_servers section
    bootstrap_list = data.get('bootstrap_servers', [])
    if not isinstance(bootstrap_list, list):
        raise ConfigError("'bootstrap_servers' must be a list")

    bootstrap_servers = []
    seen_ids = set()

    for idx, peer in enumerate(bootstrap_list):
        if not isinstance(peer, dict):
            raise ConfigError(f"bootstrap_servers[{idx}] must be a mapping")

        # Validate peer server_id
        peer_id = peer.get('server_id')
        if not peer_id:
            raise ConfigError(f"bootstrap_servers[{idx}]: missing server_id")
        if not isinstance(peer_id, str):
            raise ConfigError(f"bootstrap_servers[{idx}]: server_id must be a string")
        if not validate_uuid_v4(peer_id):
            raise ConfigError(f"bootstrap_servers[{idx}]: invalid UUID v4: {peer_id}")

        # Check for duplicates
        if peer_id in seen_ids:
            raise ConfigError(f"Duplicate server_id in bootstrap list: {peer_id}")
        if peer_id == server_id:
            raise ConfigError(f"bootstrap_servers[{idx}]: cannot bootstrap from self")
        seen_ids.add(peer_id)

        # Validate host
        peer_host = peer.get('host')
        if not peer_host:
            raise ConfigError(f"bootstrap_servers[{idx}]: missing host")
        if not isinstance(peer_host, str):
            raise ConfigError(f"bootstrap_servers[{idx}]: host must be a string")

        # Validate port
        peer_port = peer.get('port')
        if peer_port is None:
            raise ConfigError(f"bootstrap_servers[{idx}]: missing port")
        if not isinstance(peer_port, int):
            raise ConfigError(f"bootstrap_servers[{idx}]: port must be an integer")
        if not (1 <= peer_port <= 65535):
            raise ConfigError(f"bootstrap_servers[{idx}]: port must be between 1-65535")

        # Validate pubkey (base64url encoded RSA-4096 PEM)
        peer_pubkey = peer.get('pubkey')
        if not peer_pubkey:
            raise ConfigError(f"bootstrap_servers[{idx}]: missing pubkey")
        if not isinstance(peer_pubkey, str):
            raise ConfigError(f"bootstrap_servers[{idx}]: pubkey must be a string")
        if not validate_base64url(peer_pubkey):
            raise ConfigError(f"bootstrap_servers[{idx}]: pubkey must be base64url encoded (no padding)")

        # Optional name
        peer_name = peer.get('name')
        if peer_name is not None and not isinstance(peer_name, str):
            raise ConfigError(f"bootstrap_servers[{idx}]: name must be a string")

        bootstrap_servers.append(BootstrapServer(
            server_id=peer_id,
            host=peer_host,
            port=peer_port,
            pubkey=peer_pubkey,
            name=peer_name
        ))

    # Return validated ServerConfig
    return ServerConfig(
        server_id=server_id,
        host=host,
        port=port,
        name=name,
        database=database,
        min_rsa_bits=min_rsa_bits,
        bootstrap_servers=bootstrap_servers
    )



def get_bootstrap_info(config: ServerConfig) -> str:
    """
    Format bootstrap configuration as human-readable string for logging
    """
    lines = [
        f"Server ID: {config.server_id}",
        f"Listening: {config.host}:{config.port}",
    ]

    if config.name:
        lines.insert(0, f"Server Name: {config.name}")

    lines.append(f"Min RSA Bits: {config.min_rsa_bits}")

    if config.bootstrap_servers:
        lines.append(f"\nBootstrap Peers ({len(config.bootstrap_servers)}):")
        for peer in config.bootstrap_servers:
            peer_label = f"{peer.name} ({peer.server_id})" if peer.name else peer.server_id
            lines.append(f"  - {peer_label}")
            lines.append(f"    Address: {peer.host}:{peer.port}")
            lines.append(f"    Pubkey: {peer.pubkey[:32]}...{peer.pubkey[-16:]}")
    else:
        lines.append("\nBootstrap Peers: None (introducer server)")

    return "\n".join(lines)

      

if __name__ == "__main__":
    """Test configuration loader"""
    try:
        config = load_config()
        print("✓ Configuration loaded successfully\n")
        print(get_bootstrap_info(config))
    except (ConfigError, FileNotFoundError) as e:
        print(f"✗ Configuration error: {e}")
        exit(1)
