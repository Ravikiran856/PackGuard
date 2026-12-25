import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/constants/api_endpoints.dart';
import '../../../core/network/api_result.dart';
import '../../../core/network/dio_client.dart';
import 'models/session_model.dart';

class SessionsRepository {
  SessionsRepository(this._dio);
  final Dio _dio;

  Future<ApiResult<List<LaptopSessionModel>>> getActiveSessions() async {
    try {
      final res = await _dio.get(ApiEndpoints.sessions);
      final raw = (res.data as Map<String, dynamic>)['sessions'] as List<dynamic>? ?? [];
      final list = raw
          .map((e) => LaptopSessionModel.fromJson(e as Map<String, dynamic>))
          .toList();
      return ApiSuccess(list);
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<LaptopSessionModel>> startSession({
    required String agentId,
    required String duration,
  }) async {
    try {
      final res = await _dio.post(
        ApiEndpoints.sessions,
        data: {'agent_id': agentId, 'duration': duration},
      );
      return ApiSuccess(
        LaptopSessionModel.fromJson(res.data as Map<String, dynamic>),
      );
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<void>> endSession({
    required String sessionId,
    bool killSwitch = false,
  }) async {
    try {
      await _dio.delete(
        ApiEndpoints.session(sessionId),
        queryParameters: {'kill_switch': killSwitch},
      );
      return const ApiSuccess(null);
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  String _message(DioException e) {
    final data = e.response?.data;
    if (data is Map && data['detail'] != null) {
      final detail = data['detail'];
      if (detail is Map && detail['message'] != null) {
        return detail['message'].toString();
      }
      return detail.toString();
    }
    return e.message ?? 'Request failed';
  }
}

final sessionsRepositoryProvider = Provider<SessionsRepository>((ref) {
  return SessionsRepository(ref.watch(dioProvider));
});
