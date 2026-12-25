import 'dart:convert';

import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/constants/api_endpoints.dart';
import '../../../core/network/api_result.dart';
import '../../../core/network/dio_client.dart';
import 'models/device_model.dart';

class DevicesRepository {
  DevicesRepository(this._dio);
  final Dio _dio;

  Future<ApiResult<List<DeviceModel>>> getDevices() async {
    try {
      final res = await _dio.get(ApiEndpoints.agents);
      final raw = res.data;
      if (raw == null) {
        return const ApiSuccess(<DeviceModel>[]);
      }

      final Map<String, dynamic> decoded;
      if (raw is Map<String, dynamic>) {
        decoded = raw;
      } else if (raw is Map) {
        decoded = Map<String, dynamic>.from(raw);
      } else if (raw is String && raw.trim().isNotEmpty) {
        final parsed = jsonDecode(raw);
        if (parsed is! Map) {
          return const ApiFailure('Unexpected response format while loading devices.');
        }
        decoded = Map<String, dynamic>.from(parsed);
      } else {
        return const ApiFailure('Unexpected response format while loading devices.');
      }

      final rawAgents = decoded['agents'];
      if (rawAgents == null) {
        return const ApiSuccess(<DeviceModel>[]);
      }
      if (rawAgents is! List) {
        return const ApiFailure('Invalid agents list in server response.');
      }

      final list = rawAgents
          .whereType<Map>()
          .map((e) => DeviceModel.fromJson(Map<String, dynamic>.from(e)))
          .toList();
      return ApiSuccess(list);
    } on FormatException catch (e) {
      return ApiFailure('Failed to parse devices response: ${e.message}');
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure('Failed to load devices: $e');
    }
  }

  Future<ApiResult<Map<String, dynamic>>> confirmLink(String userCode) async {
    try {
      final res = await _dio.post(
        ApiEndpoints.linkConfirm,
        data: {'user_code': userCode.trim()},
      );
      return ApiSuccess(res.data as Map<String, dynamic>);
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<void>> revokeDevice(String agentId) async {
    try {
      await _dio.delete(ApiEndpoints.agent(agentId));
      return const ApiSuccess(null);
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

final devicesRepositoryProvider = Provider<DevicesRepository>((ref) {
  return DevicesRepository(ref.watch(dioProvider));
});
