/*
 * Fortress 보안 엔진 테스트
 * JWT 인증 및 HMAC 서명 검증
 */

const Fortress = require('./Fortress');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

// 테스트 설정
const TEST_JWT_SECRET = process.env.JWT_SECRET || 'FALLBACK_JWT_SECRET_DO_NOT_USE_IN_PROD';
const TEST_HMAC_SECRET = process.env.HMAC_SECRET || 'FALLBACK_HMAC_SECRET_DO_NOT_USE_IN_PROD';

console.log('🧪 Fortress 보안 엔진 테스트 시작...\n');

// Test 1: issueSession
console.log('✅ Test 1: issueSession - JWT 발급');
try {
    const mockGoogleToken = 'mock_google_id_token_12345';
    const sessionToken = Fortress.issueSession(mockGoogleToken);
    
    console.log('   발급된 JWT:', sessionToken.substring(0, 50) + '...');
    
    // JWT 디코딩
    const decoded = jwt.decode(sessionToken);
    console.log('   디코드된 페이로드:', JSON.stringify(decoded, null, 2));
    
    if (decoded && decoded.id && decoded.role === 'verified_user') {
        console.log('   ✓ JWT 구조 정상\n');
    } else {
        console.log('   ✗ JWT 페이로드 오류\n');
    }
} catch (error) {
    console.log('   ✗ 에러:', error.message, '\n');
}

// Test 2: verifySession - 정상 토큰
console.log('✅ Test 2: verifySession - 정상 토큰 검증');
try {
    const sessionToken = Fortress.issueSession('mock_token');
    const verified = Fortress.verifySession(sessionToken);
    
    console.log('   검증 성공:', JSON.stringify(verified, null, 2));
    console.log('   ✓ 토큰 검증 정상\n');
} catch (error) {
    console.log('   ✗ 에러:', error.message, '\n');
}

// Test 3: verifySession - 잘못된 토큰
console.log('✅ Test 3: verifySession - 잘못된 토큰 검증');
try {
    const invalidToken = 'invalid.token.here';
    Fortress.verifySession(invalidToken);
    console.log('   ✗ 검증이 실패해야 하는데 성공함\n');
} catch (error) {
    console.log('   ✓ 예상된 에러 발생:', error.message, '\n');
}

// Test 4: signResponse
console.log('✅ Test 4: signResponse - HMAC 서명 생성');
try {
    const responseData = { userId: 'user123', status: 'success', data: { score: 95 } };
    const signed = Fortress.signResponse(responseData);
    
    console.log('   타임스탬프:', signed.timestamp);
    console.log('   서명 (처음 50자):', signed.signature.substring(0, 50) + '...');
    
    if (signed.timestamp && signed.signature && signed.signature.length === 64) {
        console.log('   ✓ HMAC SHA256 서명 정상 (64자)\n');
    } else {
        console.log('   ✗ 서명 형식 오류\n');
    }
} catch (error) {
    console.log('   ✗ 에러:', error.message, '\n');
}

// Test 5: signResponse 검증 - 서명 일관성
console.log('✅ Test 5: signResponse 검증 - 서명 일관성 테스트');
try {
    const responseData = { userId: 'user456', status: 'active' };
    const signed1 = Fortress.signResponse(responseData);
    
    // 약간의 지연 후 다시 서명
    setTimeout(() => {
        const signed2 = Fortress.signResponse(responseData);
        
        // 타임스탬프는 다르지만, 같은 데이터와 시크릿으로 검증 가능해야 함
        console.log('   첫 번째 서명:', signed1.signature.substring(0, 32) + '...');
        console.log('   두 번째 서명:', signed2.signature.substring(0, 32) + '...');
        
        if (signed1.signature !== signed2.signature) {
            console.log('   ✓ 타임스탬프 차이로 서명 다름 (정상)\n');
        }
    }, 100);
} catch (error) {
    console.log('   ✗ 에러:', error.message, '\n');
}

// Test 6: JWT 만료 테스트
console.log('✅ Test 6: JWT 만료 테스트 (30분 만료)');
try {
    const sessionToken = Fortress.issueSession('mock_token');
    const decoded = jwt.decode(sessionToken, { complete: true });
    
    const issuedAt = decoded.payload.iat;
    const expiresAt = decoded.payload.exp;
    const expirationSeconds = expiresAt - issuedAt;
    const expirationMinutes = expirationSeconds / 60;
    
    console.log('   발급 시간:', new Date(issuedAt * 1000).toISOString());
    console.log('   만료 시간:', new Date(expiresAt * 1000).toISOString());
    console.log('   유효 기간:', expirationMinutes, '분');
    
    if (expirationMinutes === 30) {
        console.log('   ✓ JWT 만료 시간 정상 (30분)\n');
    } else {
        console.log('   ✗ JWT 만료 시간 오류\n');
    }
} catch (error) {
    console.log('   ✗ 에러:', error.message, '\n');
}

// Test 7: 보안 - 환경변수 사용 확인
console.log('✅ Test 7: 보안 확인 - 비밀키 사용 현황');
try {
    const hasJwtSecret = process.env.JWT_SECRET ? '설정됨' : '미설정 (폴백 사용)';
    const hasHmacSecret = process.env.HMAC_SECRET ? '설정됨' : '미설정 (폴백 사용)';
    
    console.log('   JWT_SECRET:', hasJwtSecret);
    console.log('   HMAC_SECRET:', hasHmacSecret);
    
    if (!process.env.JWT_SECRET || !process.env.HMAC_SECRET) {
        console.log('   ⚠️  경고: 프로덕션 환경에서는 환경변수 설정 필수!\n');
    } else {
        console.log('   ✓ 비밀키 환경변수 설정됨\n');
    }
} catch (error) {
    console.log('   ✗ 에러:', error.message, '\n');
}

console.log('🎉 테스트 완료!\n');
