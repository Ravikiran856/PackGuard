class DeviceModel {
  const DeviceModel({
    required this.id,
    required this.hostname,
    required this.os,
    required this.createdAt,
    required this.lastSeen,
    required this.revoked,
  });

  final String id;
  final String hostname;
  final String os;
  final double createdAt;
  final double lastSeen;
  final bool revoked;

  factory DeviceModel.fromJson(Map<String, dynamic> json) {
    final rawId = json['agent_id'] ?? json['id'];
    final rawHostname = json['hostname'];
    final rawOs = json['os'];
    final rawRevoked = json['revoked'];

    return DeviceModel(
      id: rawId == null ? '' : rawId.toString(),
      hostname: (rawHostname is String && rawHostname.isNotEmpty)
          ? rawHostname
          : 'Unknown Device',
      os: (rawOs is String && rawOs.isNotEmpty) ? rawOs : 'Unknown OS',
      createdAt: _parseTimestamp(json['created_at']),
      lastSeen: _parseTimestamp(json['last_seen']),
      revoked: rawRevoked is bool
          ? rawRevoked
          : (rawRevoked is String ? rawRevoked.toLowerCase() == 'true' : false),
    );
  }

  static double _parseTimestamp(dynamic value) {
    if (value == null) return 0.0;
    if (value is num) return value.toDouble();
    if (value is String) {
      final trimmed = value.trim();
      if (trimmed.isEmpty) return 0.0;
      final asNum = double.tryParse(trimmed);
      if (asNum != null) return asNum;
      final dt = DateTime.tryParse(trimmed);
      if (dt != null) return dt.millisecondsSinceEpoch / 1000.0;
    }
    return 0.0;
  }

  Map<String, dynamic> toJson() => {
        'agent_id': id,
        'id': id,
        'hostname': hostname,
        'os': os,
        'created_at': createdAt,
        'last_seen': lastSeen,
        'revoked': revoked,
      };
}
