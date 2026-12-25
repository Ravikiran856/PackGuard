import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/constants/api_endpoints.dart';
import '../../../core/network/api_result.dart';
import '../../../core/network/dio_client.dart';
import 'models/approval_model.dart';

class ApprovalsRepository {
  ApprovalsRepository(this._dio);
  final Dio _dio;

  Future<ApiResult<List<PendingApprovalModel>>> getPendingApprovals() async {
    try {
      final res = await _dio.get(
        ApiEndpoints.approvals,
        queryParameters: {'status': 'pending'},
      );
      final list = ((res.data as Map<String, dynamic>)['approvals'] as List<dynamic>? ?? [])
          .map((e) => PendingApprovalModel.fromJson(e as Map<String, dynamic>))
          .toList();
      return ApiSuccess(list);
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<PendingApprovalModel>> getApproval(String approvalId) async {
    try {
      final res = await _dio.get(ApiEndpoints.approvalDetail(approvalId));
      return ApiSuccess(
        PendingApprovalModel.fromJson(res.data as Map<String, dynamic>),
      );
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<String>> decideApproval({
    required String approvalId,
    required String decision, // "approve" | "deny"
  }) async {
    try {
      final res = await _dio.post(
        ApiEndpoints.approvalDetail(approvalId),
        data: {'decision': decision},
      );
      final msg = (res.data as Map<String, dynamic>)['message'] as String? ?? 'Updated';
      return ApiSuccess(msg);
    } on DioException catch (e) {
      return ApiFailure(_message(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<void> registerFcmToken(String token) async {
    try {
      await _dio.post(
        ApiEndpoints.registerFcm,
        data: {'fcm_token': token, 'platform': 'android'},
      );
    } catch (_) {}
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

final approvalsRepositoryProvider = Provider<ApprovalsRepository>((ref) {
  return ApprovalsRepository(ref.watch(dioProvider));
});
