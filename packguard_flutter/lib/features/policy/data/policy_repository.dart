import 'package:dio/dio.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/constants/api_endpoints.dart';
import '../../../core/network/api_result.dart';
import '../../../core/network/dio_client.dart';
import 'models/policy_model.dart';

class PolicyRepository {
  PolicyRepository(this._dio);
  final Dio _dio;

  Future<ApiResult<PolicyModel>> getPolicy() async {
    try {
      final res = await _dio.get(ApiEndpoints.policy);
      return ApiSuccess(PolicyModel.fromJson(res.data as Map<String, dynamic>));
    } on DioException catch (e) {
      return ApiFailure(_msg(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  Future<ApiResult<PolicyModel>> updatePolicy(PolicyModel policy) async {
    try {
      final res = await _dio.put(ApiEndpoints.policy, data: policy.toJson());
      return ApiSuccess(PolicyModel.fromJson(res.data as Map<String, dynamic>));
    } on DioException catch (e) {
      return ApiFailure(_msg(e), statusCode: e.response?.statusCode);
    } catch (e) {
      return ApiFailure(e.toString());
    }
  }

  String _msg(DioException e) {
    final data = e.response?.data;
    if (data is Map && data['detail'] != null) return data['detail'].toString();
    return e.message ?? 'Request failed';
  }
}

final policyRepositoryProvider = Provider<PolicyRepository>((ref) {
  return PolicyRepository(ref.watch(dioProvider));
});
