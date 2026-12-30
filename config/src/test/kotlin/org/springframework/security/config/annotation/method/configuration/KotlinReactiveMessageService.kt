/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration

import kotlinx.coroutines.flow.Flow

interface KotlinReactiveMessageService {

    suspend fun suspendingNoAuth(): String

    suspend fun suspendingPreAuthorizeHasRole(): String

    suspend fun suspendingPreAuthorizeBean(id: Boolean): String

    suspend fun suspendingPostAuthorizeContainsName(): String

    suspend fun suspendingPreAuthorizeDelegate(): String

    suspend fun suspendingPrePostAuthorizeHasRoleContainsName(): String

    suspend fun suspendingFlowPreAuthorize(): Flow<Int>

    suspend fun suspendingFlowPostAuthorize(id: Boolean): Flow<Int>

    suspend fun suspendingFlowPreAuthorizeDelegate(): Flow<Int>

    suspend fun suspendingFlowPrePostAuthorizeBean(id: Boolean): Flow<Int>

    fun flowPreAuthorize(): Flow<Int>

    fun flowPostAuthorize(id: Boolean): Flow<Int>

    fun flowPreAuthorizeDelegate(): Flow<Int>

    fun flowPrePostAuthorize(id: Boolean): Flow<Int>
}
