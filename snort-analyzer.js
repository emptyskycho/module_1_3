// HTTP Request/Response Header에서 빈번하게 사용되는 단어 목록
const HTTP_HEADER_COMMON_WORDS = [
    // HTTP Methods
    'GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT',

    // HTTP Headers (Request)
    'Host', 'User-Agent', 'Accept', 'Accept-Language', 'Accept-Encoding',
    'Connection', 'Cookie', 'Referer', 'Authorization', 'Content-Type',
    'Content-Length', 'Cache-Control', 'Pragma', 'If-Modified-Since',

    // HTTP Headers (Response)
    'Server', 'Date', 'Content-Type', 'Content-Length', 'Transfer-Encoding',
    'Set-Cookie', 'Location', 'ETag', 'Last-Modified', 'Expires',

    // Common HTTP values
    'HTTP', 'http', 'HTTPS', 'https', 'text/html', 'application/json',
    'Mozilla', 'Chrome', 'Firefox', 'Safari', 'Windows', 'Linux',

    // Generic common words
    'www', 'WWW', 'html', 'HTML', 'index', 'home', 'admin', 'login',
    'user', 'password', 'page', 'content', 'data', 'info', 'file'
];

// 평가 기록 저장소
let evaluationHistory = JSON.parse(localStorage.getItem('snortHistory')) || [];

// DOM 요소
const analyzeBtn = document.getElementById('analyzeBtn');
const clearBtn = document.getElementById('clearBtn');
const saveBtn = document.getElementById('saveBtn');
const clearHistoryBtn = document.getElementById('clearHistoryBtn');
const ruleNameInput = document.getElementById('ruleName');
const snortRuleInput = document.getElementById('snortRule');
const resultSection = document.getElementById('resultSection');

// 이벤트 리스너
analyzeBtn.addEventListener('click', analyzeRule);
clearBtn.addEventListener('click', clearInputs);
saveBtn.addEventListener('click', saveToHistory);
clearHistoryBtn.addEventListener('click', clearAllHistory);

// 예제 카드 클릭 이벤트
document.querySelectorAll('.example-card').forEach(card => {
    card.addEventListener('click', function() {
        const rule = this.dataset.rule;
        snortRuleInput.value = rule;
        // 스크롤을 입력 섹션으로
        document.querySelector('.input-section').scrollIntoView({ behavior: 'smooth' });
    });
});

// Snort 룰 파싱 함수
function parseSnortRule(rule) {
    const parsed = {
        valid: false,
        action: '',
        protocol: '',
        srcIP: '',
        srcPort: '',
        direction: '',
        dstIP: '',
        dstPort: '',
        options: {},
        content: [],
        pcre: []
    };

    try {
        // 기본 구조 파싱: action protocol srcIP srcPort direction dstIP dstPort (options)
        const mainPattern = /^(\w+)\s+(\w+)\s+([\S]+)\s+([\S]+)\s+(->|<>)\s+([\S]+)\s+([\S]+)\s+\((.*)\)$/;
        const match = rule.trim().match(mainPattern);

        if (!match) {
            return parsed;
        }

        parsed.valid = true;
        parsed.action = match[1];
        parsed.protocol = match[2];
        parsed.srcIP = match[3];
        parsed.srcPort = match[4];
        parsed.direction = match[5];
        parsed.dstIP = match[6];
        parsed.dstPort = match[7];

        // 옵션 파싱
        const optionsStr = match[8];
        const optionPattern = /(\w+):\s*"([^"]+)"|(\w+):\s*([^;]+)/g;
        let optionMatch;

        while ((optionMatch = optionPattern.exec(optionsStr)) !== null) {
            const key = optionMatch[1] || optionMatch[3];
            const value = optionMatch[2] || optionMatch[4];

            if (key === 'content') {
                parsed.content.push(value.trim());
            } else if (key === 'pcre') {
                parsed.pcre.push(value.trim());
            }

            parsed.options[key] = value ? value.trim() : true;
        }

    } catch (error) {
        console.error('Rule parsing error:', error);
    }

    return parsed;
}

// 룰 분석 함수
function analyzeRule() {
    const ruleName = ruleNameInput.value.trim() || 'Unnamed Rule';
    const ruleText = snortRuleInput.value.trim();

    if (!ruleText) {
        alert('Please enter a Snort rule to analyze.');
        return;
    }

    const parsed = parseSnortRule(ruleText);

    if (!parsed.valid) {
        alert('Invalid Snort rule format. Please check the syntax.');
        return;
    }

    // 점수 계산
    const scores = calculateScore(parsed);
    const totalScore = scores.total;

    // 결과 표시
    displayResults(ruleName, ruleText, parsed, scores, totalScore);
}

// PCRE 복잡도 계산 함수
function calculatePcreComplexity(pcrePattern) {
    let complexity = 0;

    // 기본 복잡도
    complexity += 10;

    // 복잡한 패턴들 체크
    if (pcrePattern.includes('.*') || pcrePattern.includes('.+')) complexity += 15; // greedy quantifiers
    if (pcrePattern.includes('(?:')) complexity += 5; // non-capturing groups
    if (pcrePattern.includes('(?=') || pcrePattern.includes('(?!')) complexity += 10; // lookahead
    if (pcrePattern.includes('(?<=') || pcrePattern.includes('(?<!')) complexity += 10; // lookbehind
    if (pcrePattern.includes('\\b')) complexity += 5; // word boundaries
    if (pcrePattern.includes('{') && pcrePattern.includes('}')) complexity += 8; // repetition ranges
    if (pcrePattern.includes('[^')) complexity += 5; // negated character class
    if (pcrePattern.includes('|')) complexity += (pcrePattern.match(/\|/g) || []).length * 5; // alternation
    if (pcrePattern.includes('(') && pcrePattern.includes(')')) {
        const groupCount = (pcrePattern.match(/\(/g) || []).length;
        complexity += groupCount * 3; // capturing groups
    }

    // 패턴 길이에 따른 복잡도
    complexity += Math.floor(pcrePattern.length / 10);

    return Math.min(complexity, 100);
}

// 점수 계산 함수
function calculateScore(parsed) {
    const scores = {
        basic: 0,
        content: 0,
        performance: 0,
        total: 0,
        details: {
            protocolSpecific: false,
            portSpecific: false,
            hasContent: false,
            contentLengthOk: false,
            contentLengths: [],
            httpCommonWords: [],
            pcreCount: 0,
            pcreComplexity: 0,
            multiplePcre: false,
            estimatedCPU: 0
        }
    };

    // === 1차 평가: 기본 룰 구조 (40점) ===

    // 프로토콜이 'any'가 아니면 +12점
    if (parsed.protocol.toLowerCase() !== 'any') {
        scores.basic += 12;
        scores.details.protocolSpecific = true;
    }

    // 목적지 포트가 'any'가 아니면 +12점
    if (parsed.dstPort.toLowerCase() !== 'any') {
        scores.basic += 12;
        scores.details.portSpecific = true;
    }

    // content가 포함되어 있으면 +8점
    if (parsed.content.length > 0) {
        scores.basic += 8;
        scores.details.hasContent = true;
    }

    // content 길이 체크 (5자 이상)
    if (parsed.content.length > 0) {
        // 각 content의 실제 길이 계산 (hex 바이트 제외한 순수 길이)
        const contentLengths = parsed.content.map(content => {
            // hex 바이트 패턴 제거 (|XX|)
            const cleanContent = content.replace(/\|[0-9A-Fa-f\s]+\|/g, '');
            return cleanContent.length;
        });

        scores.details.contentLengths = contentLengths;

        // 모든 content가 5자 이상이면 +8점
        const allLongEnough = contentLengths.every(len => len >= 5);
        if (allLongEnough) {
            scores.basic += 8;
            scores.details.contentLengthOk = true;
        } else {
            // 일부만 5자 이상이면 부분 점수
            const longEnoughCount = contentLengths.filter(len => len >= 5).length;
            const partialScore = Math.floor((longEnoughCount / contentLengths.length) * 8);
            scores.basic += partialScore;
            scores.details.contentLengthOk = false;
        }
    }

    // === 2차 평가: Content 품질 & PCRE 분석 (30점) ===

    let secondaryScore = 30; // 시작 점수

    // 2-1. HTTP Header 빈번 단어 체크
    if (parsed.content.length > 0) {
        const foundCommonWords = [];

        // 각 content를 HTTP 빈번 단어와 비교
        parsed.content.forEach(content => {
            const contentLower = content.toLowerCase();
            HTTP_HEADER_COMMON_WORDS.forEach(word => {
                if (contentLower.includes(word.toLowerCase())) {
                    foundCommonWords.push(word);
                }
            });
        });

        // 중복 제거
        const uniqueCommonWords = [...new Set(foundCommonWords)];
        scores.details.httpCommonWords = uniqueCommonWords;

        // HTTP 빈번 단어를 사용하면 감점 (단어당 -3점, 최대 -12점)
        secondaryScore -= Math.min(uniqueCommonWords.length * 3, 12);
    }

    // 2-2. PCRE 복잡도 체크
    if (parsed.pcre.length > 0) {
        let totalComplexity = 0;
        parsed.pcre.forEach(pcrePattern => {
            totalComplexity += calculatePcreComplexity(pcrePattern);
        });

        const avgComplexity = totalComplexity / parsed.pcre.length;
        scores.details.pcreComplexity = Math.round(avgComplexity);

        // PCRE가 복잡하면 감점 (복잡도에 따라 최대 -8점)
        if (avgComplexity > 70) {
            secondaryScore -= 8;
        } else if (avgComplexity > 50) {
            secondaryScore -= 5;
        } else if (avgComplexity > 30) {
            secondaryScore -= 3;
        }
    }

    // 2-3. PCRE 개수 체크
    scores.details.pcreCount = parsed.pcre.length;
    if (parsed.pcre.length >= 2) {
        scores.details.multiplePcre = true;
        // PCRE가 2개 이상이면 감점 (개당 -3점, 최대 -9점)
        secondaryScore -= Math.min((parsed.pcre.length - 1) * 3, 9);
    }

    scores.content = Math.max(secondaryScore, 5);

    // === 3차 평가: 성능 영향 (30점) ===

    // CPU 사용률 추정 (시뮬레이션)
    let cpuUsage = 20; // 기본값

    // 프로토콜이 any면 CPU 사용률 증가
    if (parsed.protocol.toLowerCase() === 'any') {
        cpuUsage += 20;
    }

    // 포트가 any면 CPU 사용률 증가
    if (parsed.dstPort.toLowerCase() === 'any') {
        cpuUsage += 15;
    }

    // content가 많으면 CPU 사용률 증가
    cpuUsage += parsed.content.length * 5;

    // HTTP 빈번 단어를 사용하면 CPU 사용률 증가 (많은 매칭)
    cpuUsage += scores.details.httpCommonWords.length * 3;

    // pcre(정규표현식)이 있으면 CPU 사용률 증가
    if (parsed.pcre.length > 0) {
        // pcre 개수에 따라 CPU 사용률 증가
        cpuUsage += parsed.pcre.length * 10;

        // pcre 복잡도에 따라 추가 증가
        cpuUsage += Math.floor(scores.details.pcreComplexity / 5);
    }

    cpuUsage = Math.min(cpuUsage, 100);
    scores.details.estimatedCPU = cpuUsage;

    // CPU 사용률이 낮을수록 높은 점수
    if (cpuUsage <= 30) {
        scores.performance = 30;
    } else if (cpuUsage <= 50) {
        scores.performance = 25;
    } else if (cpuUsage <= 70) {
        scores.performance = 20;
    } else if (cpuUsage <= 85) {
        scores.performance = 15;
    } else {
        scores.performance = 10;
    }

    // 총점 계산
    scores.total = scores.basic + scores.content + scores.performance;

    return scores;
}

// 결과 표시 함수
function displayResults(ruleName, ruleText, parsed, scores, totalScore) {
    // 결과 섹션 표시
    resultSection.style.display = 'block';
    resultSection.scrollIntoView({ behavior: 'smooth' });

    // 점수 애니메이션
    animateScore(totalScore);

    // 등급 및 설명
    const grade = getGrade(totalScore);
    document.getElementById('gradeText').textContent = `Grade: ${grade.letter}`;
    document.getElementById('gradeDescription').textContent = grade.description;

    // 등급별 색상 변경
    const scoreCircle = document.getElementById('scoreCircle');
    scoreCircle.style.stroke = grade.color;

    // 세부 점수 표시
    document.getElementById('score1').textContent = `${scores.basic} pts`;
    document.getElementById('score2').textContent = `${scores.content} pts`;
    document.getElementById('score3').textContent = `${scores.performance} pts`;

    // 1차 평가 상세
    updateCheckItem('check-protocol', scores.details.protocolSpecific,
        `Protocol is ${scores.details.protocolSpecific ? 'specific' : 'ANY (generic)'}`);
    updateCheckItem('check-port', scores.details.portSpecific,
        `Destination port is ${scores.details.portSpecific ? 'specific' : 'ANY (generic)'}`);
    updateCheckItem('check-content', scores.details.hasContent,
        `Content field is ${scores.details.hasContent ? 'present' : 'missing'}`);

    // content 길이 체크
    if (scores.details.hasContent) {
        const allLongEnough = scores.details.contentLengths.every(len => len >= 5);
        updateCheckItem('check-content-length', allLongEnough,
            allLongEnough ? 'All content patterns are ≥5 characters (good)' : 'Some content patterns are too short (<5 chars)');

        let lengthInfo = `Content pattern lengths: `;
        scores.details.contentLengths.forEach((len, idx) => {
            const status = len >= 5 ? '✓' : '✗';
            const color = len >= 5 ? '#27ae60' : '#e74c3c';
            lengthInfo += `<span style="color: ${color};">${status} Pattern #${idx + 1}: ${len} chars</span>  `;
        });
        document.getElementById('content-length-info').innerHTML = lengthInfo;
    } else {
        updateCheckItem('check-content-length', false, 'No content field to check');
        document.getElementById('content-length-info').textContent = 'Add content patterns to improve rule specificity.';
    }

    // 2차 평가 상세
    const hasCommonWords = scores.details.httpCommonWords.length > 0;
    updateCheckItem('check-http-words', !hasCommonWords,
        hasCommonWords ? 'Contains HTTP header common words (high false positive risk)' : 'No HTTP header common words detected (good)');

    if (hasCommonWords) {
        document.getElementById('http-words-list').textContent =
            `Found common words (${scores.details.httpCommonWords.length}): ${scores.details.httpCommonWords.slice(0, 10).join(', ')}${scores.details.httpCommonWords.length > 10 ? '...' : ''}`;
    } else {
        document.getElementById('http-words-list').textContent =
            'Content uses specific patterns, reducing false positives.';
    }

    // PCRE 복잡도 체크
    if (parsed.pcre.length > 0) {
        const complexityGood = scores.details.pcreComplexity < 40;
        updateCheckItem('check-pcre-complexity', complexityGood,
            `PCRE complexity: ${scores.details.pcreComplexity}/100 (${complexityGood ? 'simple' : scores.details.pcreComplexity < 70 ? 'moderate' : 'complex'})`);

        document.getElementById('pcre-complexity-info').innerHTML = `
            <div style="margin-bottom: 10px;">Average PCRE Complexity: ${scores.details.pcreComplexity}/100</div>
            <div class="progress-bar" style="height: 20px; background: #e0e0e0; border-radius: 10px; overflow: hidden;">
                <div style="width: ${scores.details.pcreComplexity}%; height: 100%; background: ${scores.details.pcreComplexity < 40 ? '#27ae60' : scores.details.pcreComplexity < 70 ? '#f39c12' : '#e74c3c'}; transition: width 1s ease;"></div>
            </div>
            <div style="margin-top: 8px; font-size: 12px;">PCRE patterns: ${parsed.pcre.map((p, i) => `<br/>#${i+1}: ${p.length > 50 ? p.substring(0, 50) + '...' : p}`).join('')}</div>
        `;
    } else {
        updateCheckItem('check-pcre-complexity', true, 'No PCRE patterns (good for performance)');
        document.getElementById('pcre-complexity-info').textContent = 'No PCRE patterns found in this rule.';
    }

    // PCRE 개수 체크
    const pcreCountGood = parsed.pcre.length < 2;
    updateCheckItem('check-pcre-count', pcreCountGood,
        `PCRE count: ${parsed.pcre.length} (${pcreCountGood ? 'good' : 'multiple PCRE patterns impact performance'})`);

    if (parsed.pcre.length >= 2) {
        document.getElementById('pcre-count-info').textContent =
            `Warning: Multiple PCRE patterns (${parsed.pcre.length}) can significantly impact performance. Consider consolidating or using content matches.`;
    } else if (parsed.pcre.length === 1) {
        document.getElementById('pcre-count-info').textContent =
            'Single PCRE pattern is acceptable, but ensure it\'s not overly complex.';
    } else {
        document.getElementById('pcre-count-info').textContent =
            'No PCRE patterns - optimal for performance.';
    }

    // 3차 평가 상세
    const cpuUsage = scores.details.estimatedCPU;
    const cpuGood = cpuUsage < 50;
    updateCheckItem('check-cpu', cpuGood,
        `Estimated CPU usage: ${cpuUsage}% (${cpuGood ? 'acceptable' : 'high'})`);

    document.getElementById('cpu-info').innerHTML = `
        <div style="margin-bottom: 10px;">CPU Usage: ${cpuUsage}%</div>
        <div class="progress-bar" style="height: 20px; background: #e0e0e0; border-radius: 10px; overflow: hidden;">
            <div style="width: ${cpuUsage}%; height: 100%; background: ${cpuUsage < 50 ? '#27ae60' : cpuUsage < 70 ? '#f39c12' : '#e74c3c'}; transition: width 1s ease;"></div>
        </div>
    `;

    // 개선 권장사항
    generateRecommendations(parsed, scores);
}

// 체크 아이템 업데이트
function updateCheckItem(id, passed, text) {
    const element = document.getElementById(id);
    element.className = 'check-item ' + (passed ? 'pass' : 'fail');
    element.querySelector('.check-icon').textContent = passed ? '✓' : '✗';
    element.querySelector('span:last-child').textContent = text;
}

// 점수 애니메이션
function animateScore(score) {
    const scoreValue = document.getElementById('scoreValue');
    const scoreCircle = document.getElementById('scoreCircle');
    const circumference = 565.48;
    const offset = circumference - (score / 100) * circumference;

    let currentScore = 0;
    const increment = score / 50;
    const timer = setInterval(() => {
        currentScore += increment;
        if (currentScore >= score) {
            currentScore = score;
            clearInterval(timer);
        }
        scoreValue.textContent = Math.round(currentScore);
    }, 20);

    scoreCircle.style.strokeDashoffset = offset;
}

// 등급 계산
function getGrade(score) {
    if (score >= 90) {
        return { letter: 'A+', description: 'Excellent - Highly optimized rule', color: '#27ae60' };
    } else if (score >= 80) {
        return { letter: 'A', description: 'Very Good - Well optimized rule', color: '#2ecc71' };
    } else if (score >= 70) {
        return { letter: 'B', description: 'Good - Room for improvement', color: '#3498db' };
    } else if (score >= 60) {
        return { letter: 'C', description: 'Fair - Needs optimization', color: '#f39c12' };
    } else if (score >= 50) {
        return { letter: 'D', description: 'Poor - Significant optimization needed', color: '#e67e22' };
    } else {
        return { letter: 'F', description: 'Very Poor - Major optimization required', color: '#e74c3c' };
    }
}

// 권장사항 생성
function generateRecommendations(parsed, scores) {
    const recommendations = [];

    if (!scores.details.protocolSpecific) {
        recommendations.push('Specify the protocol instead of using "any" to reduce false positives and improve performance.');
    }

    if (!scores.details.portSpecific) {
        recommendations.push('Specify the destination port instead of using "any" to narrow down the rule scope.');
    }

    if (!scores.details.hasContent) {
        recommendations.push('Add a content field to make the rule more specific and reduce false positives.');
    }

    if (scores.details.hasContent && !scores.details.contentLengthOk) {
        const shortContents = scores.details.contentLengths.filter(len => len < 5).length;
        recommendations.push(`${shortContents} content pattern(s) are too short (less than 5 characters). Short patterns increase false positives. Use longer, more specific patterns.`);
    }

    if (scores.details.httpCommonWords.length > 0) {
        recommendations.push('Avoid using common HTTP header words in content fields. Use more specific patterns or byte sequences to reduce false positives.');
    }

    if (scores.details.pcreComplexity > 70) {
        recommendations.push('PCRE pattern is highly complex. Consider simplifying the regex or breaking it into multiple content matches.');
    }

    if (scores.details.multiplePcre) {
        recommendations.push('Multiple PCRE patterns detected. This can severely impact performance. Consider consolidating into a single pattern or using content matches instead.');
    }

    if (scores.details.estimatedCPU > 70) {
        recommendations.push('This rule may have high CPU usage. Consider using more specific matching criteria or fast_pattern modifier.');
    }

    if (parsed.content.length > 3) {
        recommendations.push('Multiple content matches can impact performance. Consider consolidating or using pcre if appropriate.');
    }

    if (recommendations.length === 0) {
        recommendations.push('This is a well-optimized rule. No major recommendations.');
    }

    // 권장사항 표시
    const list = document.getElementById('recommendationsList');
    list.innerHTML = '';
    recommendations.forEach(rec => {
        const li = document.createElement('li');
        li.textContent = rec;
        list.appendChild(li);
    });
}

// 입력 초기화
function clearInputs() {
    ruleNameInput.value = '';
    snortRuleInput.value = '';
    resultSection.style.display = 'none';
}

// 평가 기록에 저장
function saveToHistory() {
    const ruleName = ruleNameInput.value.trim() || 'Unnamed Rule';
    const ruleText = snortRuleInput.value.trim();
    const scoreValue = parseInt(document.getElementById('scoreValue').textContent);

    const historyItem = {
        id: Date.now(),
        name: ruleName,
        rule: ruleText,
        score: scoreValue,
        timestamp: new Date().toISOString()
    };

    evaluationHistory.unshift(historyItem);
    localStorage.setItem('snortHistory', JSON.stringify(evaluationHistory));

    renderHistory();
    alert('Rule evaluation saved to history!');
}

// 기록 렌더링
function renderHistory() {
    const historyList = document.getElementById('historyList');

    if (evaluationHistory.length === 0) {
        historyList.innerHTML = '<p class="empty-message">No evaluation history yet</p>';
        return;
    }

    historyList.innerHTML = '';
    evaluationHistory.forEach(item => {
        const div = document.createElement('div');
        div.className = 'history-item';

        const grade = getGrade(item.score);
        const scoreClass = grade.letter.toLowerCase().replace('+', '').replace('-', '');

        div.innerHTML = `
            <div class="history-item-header">
                <span class="history-item-name">${item.name}</span>
                <span class="history-item-score ${getScoreClass(item.score)}">${item.score}</span>
            </div>
            <div class="history-item-rule">${item.rule}</div>
            <div class="history-item-time">${new Date(item.timestamp).toLocaleString()}</div>
            <div class="history-item-actions">
                <button class="btn-load" onclick="loadFromHistory(${item.id})">Load</button>
                <button class="btn-delete" onclick="deleteFromHistory(${item.id})">Delete</button>
            </div>
        `;

        historyList.appendChild(div);
    });
}

// 점수별 CSS 클래스
function getScoreClass(score) {
    if (score >= 90) return 'excellent';
    if (score >= 80) return 'good';
    if (score >= 70) return 'good';
    if (score >= 60) return 'fair';
    if (score >= 50) return 'poor';
    return 'very-poor';
}

// 기록에서 불러오기
function loadFromHistory(id) {
    const item = evaluationHistory.find(h => h.id === id);
    if (item) {
        ruleNameInput.value = item.name;
        snortRuleInput.value = item.rule;
        document.querySelector('.input-section').scrollIntoView({ behavior: 'smooth' });
    }
}

// 기록에서 삭제
function deleteFromHistory(id) {
    if (confirm('Are you sure you want to delete this evaluation?')) {
        evaluationHistory = evaluationHistory.filter(h => h.id !== id);
        localStorage.setItem('snortHistory', JSON.stringify(evaluationHistory));
        renderHistory();
    }
}

// 전체 기록 삭제
function clearAllHistory() {
    if (confirm('Are you sure you want to clear all evaluation history?')) {
        evaluationHistory = [];
        localStorage.removeItem('snortHistory');
        renderHistory();
    }
}

// 페이지 로드 시 기록 렌더링
renderHistory();
