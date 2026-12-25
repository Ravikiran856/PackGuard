import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/constants/api_endpoints.dart';
import '../../../core/network/api_result.dart';
import '../../../core/network/dio_client.dart';

class AuditEntryModel {
  const AuditEntryModel({
    required this.entryId,
    required this.eventType,
    this.agentId,
    this.hostname,
    this.packageName,
    this.version,
    this.verdict,
    required this.timestamp,
    required this.details,
  });

  final String entryId;
  final String eventType;
  final String? agentId;
  final String? hostname;
  final String? packageName;
  final String? version;
  final String? verdict;
  final String timestamp;
  final Map<String, dynamic> details;

  factory AuditEntryModel.fromJson(Map<String, dynamic> json) {
    return AuditEntryModel(
      entryId: (json['entry_id'] ?? '') as String,
      eventType: (json['event_type'] ?? '') as String,
      agentId: json['agent_id'] as String?,
      hostname: json['hostname'] as String?,
      packageName: json['package_name'] as String?,
      version: json['version'] as String?,
      verdict: json['verdict'] as String?,
      timestamp: (json['timestamp'] ?? '') as String,
      details: Map<String, dynamic>.from((json['details'] as Map?) ?? {}),
    );
  }
}

class AuditFilterState {
  const AuditFilterState({
    this.agentId,
    this.packageQuery = '',
    this.verdict,
  });

  final String? agentId;
  final String packageQuery;
  final String? verdict;

  AuditFilterState copyWith({
    String? agentId,
    bool clearAgent = false,
    String? packageQuery,
    String? verdict,
    bool clearVerdict = false,
  }) {
    return AuditFilterState(
      agentId: clearAgent ? null : (agentId ?? this.agentId),
      packageQuery: packageQuery ?? this.packageQuery,
      verdict: clearVerdict ? null : (verdict ?? this.verdict),
    );
  }
}

class AuditRepository {
  AuditRepository(this._dio);
  final Dio _dio;

  Future<ApiResult<List<AuditEntryModel>>> getAuditLogs(AuditFilterState filter) async {
    try {
      final params = <String, dynamic>{'limit': 100};
      if (filter.agentId != null && filter.agentId!.isNotEmpty) {
        params['agent_id'] = filter.agentId;
      }
      if (filter.packageQuery.trim().isNotEmpty) {
        params['package'] = filter.packageQuery.trim();
      }
      if (filter.verdict != null && filter.verdict!.isNotEmpty) {
        params['verdict'] = filter.verdict;
      }

      final res = await _dio.get(ApiEndpoints.audit, queryParameters: params);
      final raw = (res.data as Map<String, dynamic>)['entries'] as List<dynamic>? ?? [];
      return ApiSuccess(
        raw.map((e) => AuditEntryModel.fromJson(e as Map<String, dynamic>)).toList(),
      );
    } on DioException catch (e) {
      return ApiFailure(e.message ?? 'Failed to fetch audit log');
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }
}

final auditRepositoryProvider = Provider<AuditRepository>((ref) {
  return AuditRepository(ref.watch(dioProvider));
});

final auditFilterProvider = StateProvider<AuditFilterState>((ref) => const AuditFilterState());

final auditEntriesProvider = FutureProvider<List<AuditEntryModel>>((ref) async {
  final filter = ref.watch(auditFilterProvider);
  final res = await ref.read(auditRepositoryProvider).getAuditLogs(filter);
  if (res is ApiSuccess<List<AuditEntryModel>>) return res.data;
  if (res is ApiFailure<List<AuditEntryModel>>) throw Exception(res.message);
  return [];
});
