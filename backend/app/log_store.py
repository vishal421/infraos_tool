from elasticsearch import Elasticsearch, BadRequestError

class ElasticsearchLogStore:
    def __init__(self, url: str):
        self._es = Elasticsearch(url)

        if not self._es.indices.exists(index=INDEX_NAME):
            self._es.indices.create(
                index=INDEX_NAME,
                mappings={
                    "properties": {
                        "timestamp": {"type": "date"},
                        "device_id": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "event_type": {"type": "keyword"},
                        "src_ip": {"type": "ip"},
                        "dst_ip": {"type": "ip"},
                        "action": {"type": "keyword"},
                        "app": {"type": "keyword"},
                        "user": {"type": "keyword"},
                        "url": {"type": "keyword"},
                        "category": {"type": "keyword"},
                        "bytes_total": {"type": "long"},
                        "matched_rule": {"type": "keyword"},
                        "raw_original": {"type": "text"},
                        "threat_name": {"type": "keyword"},
                    }
                },
            )

    def add(self, events: list[LogEvent]) -> None:
        for e in events:
            self._es.index(
                index=INDEX_NAME,
                document={
                    "device_id": e.device_id,
                    "timestamp": e.timestamp.isoformat(),
                    "severity": e.severity,
                    "event_type": e.event_type.value,
                    "src_ip": e.src_ip,
                    "dst_ip": e.dst_ip,
                    "action": e.action,
                    "raw_original": e.raw_original,
                    "threat_name": e.threat_name,
                    "url": e.url,
                    "category": e.category,
                    "user": e.user,
                    "app": e.app,
                    "bytes_total": e.bytes_total,
                    "matched_rule": e.matched_rule,
                },
            )

    def search(
        self,
        device_id: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        action: Optional[str] = None,
        event_type: Optional[str] = None,
        app: Optional[str] = None,
        since: Optional[datetime] = None,
        limit: int = 200,
    ) -> list[LogEvent]:

        must = []

        if device_id:
            must.append({"term": {"device_id": device_id}})

        if src_ip:
            must.append({"term": {"src_ip": src_ip}})

        if dst_ip:
            must.append({"term": {"dst_ip": dst_ip}})

        if action:
            must.append({"term": {"action": action}})

        if event_type:
            must.append({"term": {"event_type": event_type}})

        if app:
            must.append({"term": {"app": app}})

        if since:
            must.append({"range": {"timestamp": {"gte": since.isoformat()}}})

        query = {"bool": {"must": must}} if must else {"match_all": {}}

        try:
            resp = self._es.search(
                index=INDEX_NAME,
                query=query,
                size=limit,
                sort=[
                    {
                        "timestamp": {
                            "order": "desc",
                            "unmapped_type": "date",
                        }
                    }
                ],
            )
        except BadRequestError:
            return []

        events = []

        for hit in resp["hits"]["hits"]:
            src = hit["_source"]

            events.append(
                LogEvent(
                    device_id=src["device_id"],
                    timestamp=datetime.fromisoformat(src["timestamp"]),
                    severity=src["severity"],
                    event_type=LogEventType(src["event_type"]),
                    src_ip=src.get("src_ip"),
                    dst_ip=src.get("dst_ip"),
                    action=src.get("action"),
                    raw_original=src.get("raw_original", ""),
                    threat_name=src.get("threat_name"),
                    url=src.get("url"),
                    category=src.get("category"),
                    user=src.get("user"),
                    app=src.get("app"),
                    bytes_total=src.get("bytes_total"),
                    matched_rule=src.get("matched_rule"),
                )
            )

        return events
