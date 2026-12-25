import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/constants/api_endpoints.dart';
import '../../../core/network/api_result.dart';
import '../../../core/network/dio_client.dart';
import 'models/install_model.dart';

class InstallsRepository {
  InstallsRepository(this._dio);
  final Dio _dio;

  Future<ApiResult<List<InstallAuditSummary>>> getInstalls({
    int limit = 20,
    int offset = 0,
  }) async {
    try {
      final res = await _dio.get(
        ApiEndpoints.installs,
        queryParameters: {'limit': limit, 'offset': offset},
      );
      final raw = res.data;
      final Map<String, dynamic> decoded;
      if (raw is Map<String, dynamic>) {
        decoded = raw;
      } else if (raw is Map) {
        decoded = Map<String, dynamic>.from(raw);
      } else if (raw is String && raw.trim().isNotEmpty) {
        final parsed = jsonDecode(raw);
        if (parsed is! Map) {
          return const ApiFailure('Invalid installs response format');
        }
        decoded = Map<String, dynamic>.from(parsed);
      } else {
        return const ApiFailure('Empty installs response');
      }

      final rawItems = decoded['items'];
      final items = rawItems is List
          ? rawItems
              .whereType<Map>()
              .map((e) => InstallAuditSummary.fromJson(Map<String, dynamic>.from(e)))
              .toList()
          : <InstallAuditSummary>[];
      return ApiSuccess(items);
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<InstallDetailModel>> getInstallDetail(String id) async {
    try {
      final res = await _dio.get(ApiEndpoints.installDetail(id));
      final raw = res.data;
      final Map<String, dynamic> decoded;
      if (raw is Map<String, dynamic>) {
        decoded = raw;
      } else if (raw is Map) {
        decoded = Map<String, dynamic>.from(raw);
      } else if (raw is String && raw.trim().isNotEmpty) {
        final parsed = jsonDecode(raw);
        if (parsed is! Map) {
          return const ApiFailure('Invalid install detail response format');
        }
        decoded = Map<String, dynamic>.from(parsed);
      } else {
        return const ApiFailure('Empty install detail response');
      }
      return ApiSuccess(InstallDetailModel.fromJson(decoded));
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  String _message(DioException e) {
    final data = e.response?.data;
    if (data is Map && data['detail'] != null) return data['detail'].toString();
    return e.message ?? 'Request failed';
  }
}

final installsRepositoryProvider = Provider<InstallsRepository>((ref) {
  return InstallsRepository(ref.watch(dioProvider));
});
