/*
 * Focus: Rational logic, Identity verification, Immutable audit trail.
 * # 올바른 구조와 합리적 논리로 설계된 서버 보안 엔진 (인증 및 서명)
 */
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

class Fortress {
    constructor() {
        // 환경 변수에서 비밀키 로드 (클라이언트에는 절대 노출되지 않음)
        this.jwtSecret = process.env.JWT_SECRET || 'FALLBACK_JWT_SECRET_DO_NOT_USE_IN_PROD';
        this.hmacSecret = process.env.HMAC_SECRET || 'FALLBACK_HMAC_SECRET_DO_NOT_USE_IN_PROD';
    }

    /**
     * # 도리가 바르면 행동이 옳다: 구글 ID 토큰을 검증하고 내부 세션(JWT)을 발행
     */
    issueSession(googleIdToken) {
        // [Scientific Approach] Here you would use google-auth-library to verify the idToken.
        // Mocking verification for MVP:
        const userId = "USER_EXTRACTED_FROM_GOOGLE_TOKEN"; 
        
        const payload = { id: userId, role: 'verified_user' };
        const options = { expiresIn: '30m' }; // 30분 단기 세션
        
        return jwt.sign(payload, this.jwtSecret, options);
    }

    /**
     * # 검증된 자만 통과시킨다: 요청의 JWT 세션 유효성 검증
     */
    verifySession(sessionToken) {
        try {
            return jwt.verify(sessionToken, this.jwtSecret);
        } catch (error) {
            throw new Error("UNAUTHORIZED_ACCESS");
        }
    }

    /**
     * # 사실을 고착화하여 변하지 않는 진실을 기록함: 응답 데이터에 대한 HMAC 서명 생성
     */
    signResponse(responseData) {
        const timestamp = new Date().toISOString();
        const payloadStr = JSON.stringify(responseData);
        const fact = `${timestamp}|${payloadStr}`;
        
        const signature = crypto.createHmac('sha256', this.hmacSecret)
                                .update(fact)
                                .digest('hex');

        return { timestamp, signature };
    }
}

module.exports = new Fortress();
