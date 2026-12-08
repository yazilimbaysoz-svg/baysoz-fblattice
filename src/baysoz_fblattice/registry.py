"""Plugin parameter schemas, sensitive-parameter sets and the rule catalog.

Everything here is static, deterministic reference data. No network access and
no external services are involved.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity

__all__ = [
    "BOOLEAN_FALSE",
    "BOOLEAN_TRUE",
    "DEPRECATED_PLUGINS",
    "PLUGINS",
    "RULE_CATALOG",
    "SENSITIVE_KEYS",
    "Param",
    "RuleMeta",
    "lookup_plugin",
]


@dataclass(frozen=True, slots=True)
class Param:
    """A single declarative parameter constraint for a plugin."""

    required: bool = False
    kind: str = "string"
    choices: tuple[str, ...] = ()
    minimum: float | None = None
    maximum: float | None = None


def req(kind: str = "string", **kwargs: object) -> Param:
    return Param(required=True, kind=kind, **kwargs)  # type: ignore[arg-type]


def opt(kind: str = "string", **kwargs: object) -> Param:
    return Param(required=False, kind=kind, **kwargs)  # type: ignore[arg-type]


def enum(*choices: str, required: bool = False) -> Param:
    return Param(required=required, kind="enum", choices=choices)


def num(
    minimum: float | None = None,
    maximum: float | None = None,
    *,
    required: bool = False,
) -> Param:
    return Param(required=required, kind="numeric", minimum=minimum, maximum=maximum)


def boolean(*, required: bool = False) -> Param:
    return Param(required=required, kind="boolean")


def size(*, required: bool = False) -> Param:
    return Param(required=required, kind="size")


_TAIL = {
    "path": req(),
    "mem_buf_limit": size(),
    "rotate_wait": num(0),
    "refresh_interval": num(0),
    "skip_long_lines": boolean(),
    "skip_empty_lines": boolean(),
    "read_from_head": boolean(),
}

_FORWARD_IN = {
    "port": num(1, 65535, required=True),
    "listen": opt(),
    "shared_key": opt(),
    "self_hostname": opt(),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_HTTP_IN = {
    "port": num(1, 65535, required=True),
    "listen": opt(),
    "tls": boolean(),
    "tls.verify": boolean(),
    "successful_response": boolean(),
}

_TCP_IN = {
    "port": num(1, 65535, required=True),
    "listen": opt(),
    "format": enum("none", "json"),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_UDP_IN = {
    "port": num(1, 65535, required=True),
    "listen": opt(),
    "format": enum("none", "json"),
}

_ES_OUT = {
    "host": req(),
    "port": num(1, 65535),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_LOKI_OUT = {
    "host": req(),
    "port": num(1, 65535),
    "tls": boolean(),
    "tls.verify": boolean(),
    "labels": opt(),
}

_HTTP_OUT = {
    "host": req(),
    "port": num(1, 65535),
    "format": enum("json", "json_stream", "json_lines", "msgpack", "gelf"),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_FORWARD_OUT = {
    "host": req(),
    "port": num(1, 65535, required=True),
    "shared_key": opt(),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_INFLUX_OUT = {
    "host": req(),
    "port": num(1, 65535, required=True),
    "database": opt(),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_SPLUNK_OUT = {
    "host": req(),
    "port": num(1, 65535, required=True),
    "token": opt(),
    "tls": boolean(),
    "tls.verify": boolean(),
}

_OTEL_OUT = {
    "host": req(),
    "port": num(1, 65535, required=True),
    "tls": boolean(),
    "tls.verify": boolean(),
}

PLUGINS: dict[str, dict[str, Param]] = {
    "INPUT:tail": _TAIL,
    "INPUT:forward": _FORWARD_IN,
    "INPUT:http": _HTTP_IN,
    "INPUT:tcp": _TCP_IN,
    "INPUT:udp": _UDP_IN,
    "INPUT:syslog": {
        "port": num(1, 65535),
        "listen": opt(),
        "mode": enum("unix_udp", "unix_tcp", "udp", "tcp"),
        "format": enum("rfc3164", "rfc5424"),
    },
    "INPUT:dummy": {"tag": req(), "dummy": req(), "sample": num(0), "rate": num(0)},
    "INPUT:exec": {"command": req(), "parser": opt(), "interval": num(0)},
    "INPUT:systemd": {"max_entries": num(0), "read_from_tail": boolean()},
    "INPUT:kubernetes_events": {"tag": req()},
    "INPUT:opentelemetry": {
        "port": num(1, 65535, required=True),
        "listen": opt(),
        "tls": boolean(),
        "tls.verify": boolean(),
    },
    "INPUT:prometheus_scrape": {
        "host": req(),
        "port": num(1, 65535, required=True),
        "tls": boolean(),
        "tls.verify": boolean(),
    },
    "INPUT:winlog": {},
    "INPUT:mqtt": {},
    "INPUT:statsd": {"port": num(1, 65535), "listen": opt()},
    "INPUT:node_exporter_metrics": {"tag": opt()},
    "INPUT:fluentbit_metrics": {"tag": opt(), "port": num(1, 65535)},
    "INPUT:process_exporter_metrics": {},
    "INPUT:thermal": {},
    "FILTER:kubernetes": {
        "merge_log": boolean(),
        "keep_log": boolean(),
        "buffer_size": size(),
    },
    "FILTER:modify": {"rules": opt(), "conditions": opt()},
    "FILTER:parser": {
        "key_name": req(),
        "parser": req(),
        "reserve_data": boolean(),
        "preserve_key": boolean(),
    },
    "FILTER:grep": {"regex": req(), "exclude": opt()},
    "FILTER:record_modifier": {"record": opt(), "whitelist_key": opt(), "uuid_key": opt()},
    "FILTER:rewrite_tag": {"rule": req(), "emitter_name": req()},
    "FILTER:lua": {"script": req(), "call": req(), "protected_mode": boolean()},
    "FILTER:throttle": {"rate": num(0), "window": num(0)},
    "FILTER:nest": {
        "operation": enum("nest", "lift", required=True),
        "wildcard": req(),
        "nest_under": opt(),
        "lift_under": opt(),
    },
    "FILTER:stdout": {"format": enum("json_lines", "json", "msgpack")},
    "FILTER:geoip2": {"database": req()},
    "FILTER:alter_size": {},
    "FILTER:aws": {},
    "FILTER:expect": {},
    "FILTER:type_converter": {},
    "FILTER:multiline": {},
    "OUTPUT:es": {**_ES_OUT, "index": opt()},
    "OUTPUT:opensearch": dict(_ES_OUT),
    "OUTPUT:loki": dict(_LOKI_OUT),
    "OUTPUT:http": dict(_HTTP_OUT),
    "OUTPUT:forward": dict(_FORWARD_OUT),
    "OUTPUT:kafka": {"brokers": req(), "format": enum("json", "msgpack")},
    "OUTPUT:s3": {"bucket": req(), "region": req(), "use_put_object": boolean()},
    "OUTPUT:cloudwatch_logs": {"region": req(), "tls": boolean()},
    "OUTPUT:datadog": {
        "host": opt(),
        "port": num(1, 65535),
        "tls": boolean(),
        "tls.verify": boolean(),
    },
    "OUTPUT:influxdb": dict(_INFLUX_OUT),
    "OUTPUT:splunk": dict(_SPLUNK_OUT),
    "OUTPUT:file": {"path": req(), "format": enum("plain", "json_lines")},
    "OUTPUT:stdout": {"format": enum("json_lines", "json", "msgpack")},
    "OUTPUT:null": {},
    "OUTPUT:tcp": {
        "host": opt(),
        "port": num(1, 65535),
        "format": enum("json", "msgpack"),
        "tls": boolean(),
        "tls.verify": boolean(),
    },
    "OUTPUT:udp": {"host": opt(), "port": num(1, 65535)},
    "OUTPUT:gelf": {"host": req(), "port": num(1, 65535)},
    "OUTPUT:syslog": {"host": req(), "port": num(1, 65535), "mode": enum("tcp", "udp", "tls")},
    "OUTPUT:websocket": {"host": req(), "port": num(1, 65535)},
    "OUTPUT:prometheus_exporter": {"host": opt(), "port": num(1, 65535)},
    "OUTPUT:prometheus_remote_write": {
        "host": req(),
        "port": num(1, 65535, required=True),
        "tls": boolean(),
        "tls.verify": boolean(),
    },
    "OUTPUT:opentelemetry": dict(_OTEL_OUT),
}

DEPRECATED_PLUGINS: dict[str, str] = {
    "elasticsearch": "es",
    "amazon_cloudwatch": "cloudwatch_logs",
    "stackdriver": "stackdriver",
}

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "secret",
        "secret_key",
        "shared_key",
        "token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "private_key",
        "access_key",
        "aws_access_key_id",
        "aws_secret_access_key",
        "account_key",
        "sas_token",
        "connection_string",
        "http_passwd",
        "http_pass",
        "client_secret",
        "license_key",
        "splunk_token",
    }
)

BOOLEAN_TRUE = frozenset({"on", "true", "yes", "1"})
BOOLEAN_FALSE = frozenset({"off", "false", "no", "0"})


@dataclass(frozen=True, slots=True)
class RuleMeta:
    """Static metadata describing one rule for reports and SARIF."""

    rule_id: str
    title: str
    category: str
    severity: Severity
    description: str
    tags: tuple[str, ...] = ()


def _rule(
    rule_id: str,
    title: str,
    category: str,
    severity: Severity,
    description: str,
    tags: tuple[str, ...],
) -> RuleMeta:
    return RuleMeta(rule_id, title, category, severity, description, tags)


_CONF = "conformance"
_ROUTE = "routing"
_SEC = "security"
_E = Severity.ERROR
_W = Severity.WARNING
_I = Severity.INFO

RULE_CATALOG: dict[str, RuleMeta] = {
    meta.rule_id: meta
    for meta in (
        _rule("FB-CONF-001", "Missing [SERVICE] section", _CONF, _W,
              "A complete Fluent Bit configuration should declare a [SERVICE] section.",
              ("conformance", "service")),
        _rule("FB-CONF-002", "Invalid service Flush value", _CONF, _W,
              "The service Flush interval must be a positive integer number of seconds.",
              ("conformance", "service")),
        _rule("FB-CONF-003", "Invalid service Log_Level", _CONF, _W,
              "Log_Level must be one of off, error, warn, info, debug or trace.",
              ("conformance", "service")),
        _rule("FB-CONF-004", "Unknown or malformed section", _CONF, _E,
              "Section headers must be a known Fluent Bit section type.",
              ("conformance", "syntax")),
        _rule("FB-CONF-005", "Directive outside a section", _CONF, _E,
              "Key/value directives must appear inside a section header.",
              ("conformance", "syntax")),
        _rule("FB-CONF-006", "Section missing Name", _CONF, _E,
              "Every INPUT, FILTER and OUTPUT section must declare a plugin Name.",
              ("conformance", "plugin")),
        _rule("FB-CONF-007", "Unknown plugin name", _CONF, _W,
              "The plugin name is not part of the built-in reference catalog.",
              ("conformance", "plugin")),
        _rule("FB-CONF-008", "Missing required plugin parameter", _CONF, _E,
              "A plugin is missing a parameter that Fluent Bit requires at runtime.",
              ("conformance", "plugin")),
        _rule("FB-CONF-009", "Invalid numeric parameter", _CONF, _E,
              "A numeric parameter is not a number or is outside its valid range.",
              ("conformance", "plugin")),
        _rule("FB-CONF-010", "Invalid boolean parameter", _CONF, _E,
              "A boolean parameter must be On/Off, true/false, yes/no or 1/0.",
              ("conformance", "plugin")),
        _rule("FB-CONF-011", "Invalid enumerated parameter", _CONF, _W,
              "An enumerated parameter holds a value outside its accepted set.",
              ("conformance", "plugin")),
        _rule("FB-CONF-012", "Section without Match routing", _CONF, _W,
              "FILTER and OUTPUT sections without Match or Match_Regex receive no records.",
              ("conformance", "routing")),
        _rule("FB-CONF-013", "Conflicting Match and Match_Regex", _CONF, _E,
              "Match and Match_Regex are mutually exclusive per section.",
              ("conformance", "routing")),
        _rule("FB-CONF-014", "Deprecated plugin alias", _CONF, _W,
              "A deprecated plugin alias is used instead of the canonical name.",
              ("conformance", "plugin")),
        _rule("FB-CONF-015", "Duplicate key in section", _CONF, _W,
              "A key is declared more than once in the same section; only the last wins.",
              ("conformance", "syntax")),
        _rule("FB-CONF-016", "Undefined environment variable", _CONF, _E,
              "A configuration references an environment variable that is not defined.",
              ("conformance", "environment")),
        _rule("FB-CONF-017", "Include problem", _CONF, _E,
              "An @INCLUDE target is missing, unreadable or forms a cycle.",
              ("conformance", "include")),
        _rule("FB-CONF-018", "Invalid size parameter", _CONF, _E,
              "A size parameter is not a byte count or a value such as 5MB / 64KiB.",
              ("conformance", "plugin")),
        _rule("FB-CONF-019", "Multiple [SERVICE] sections", _CONF, _W,
              "More than one [SERVICE] section is defined; only one is expected.",
              ("conformance", "service")),
        _rule("FB-ROUTE-001", "Output can never receive records", _ROUTE, _W,
              "No input tag can reach this output, so it is dead routing.",
              ("routing", "dead-letter")),
        _rule("FB-ROUTE-002", "Input records are dropped", _ROUTE, _E,
              "An input tag is matched by no output, so its records are discarded.",
              ("routing", "data-loss")),
        _rule("FB-ROUTE-003", "Ineffective filter", _ROUTE, _W,
              "A filter matches no input tag, so it never executes.",
              ("routing", "dead-letter")),
        _rule("FB-ROUTE-004", "Invalid Match_Regex", _ROUTE, _E,
              "A Match_Regex value is not a valid regular expression.",
              ("routing", "syntax")),
        _rule("FB-ROUTE-005", "Input missing Tag", _ROUTE, _W,
              "An input without a Tag cannot be routed to filters or outputs.",
              ("routing", "syntax")),
        _rule("FB-ROUTE-006", "Duplicate output target", _ROUTE, _W,
              "Two outputs share the same plugin, match and destination, duplicating data.",
              ("routing", "duplication")),
        _rule("FB-ROUTE-007", "No [INPUT] defined", _ROUTE, _W,
              "A pipeline with no inputs can never produce records.",
              ("routing", "dead-letter")),
        _rule("FB-SEC-001", "Literal secret in configuration", _SEC, _E,
              "A credential-like parameter contains a literal secret instead of an "
              "environment reference.",
              ("security", "secrets")),
        _rule("FB-SEC-002", "TLS verification disabled", _SEC, _E,
              "TLS certificate verification is explicitly turned off.",
              ("security", "tls")),
        _rule("FB-SEC-003", "Forward output without TLS", _SEC, _W,
              "The forward output ships records without transport encryption.",
              ("security", "tls")),
        _rule("FB-SEC-004", "Listener exposed without TLS or auth", _SEC, _W,
              "A network listener bound to all interfaces has neither TLS nor authentication.",
              ("security", "exposure")),
    )
}


def lookup_plugin(kind: str, plugin: str) -> dict[str, Param] | None:
    """Return the parameter schema for ``kind``/``plugin`` if it is known."""
    return PLUGINS.get(f"{kind.upper()}:{plugin.lower()}")
