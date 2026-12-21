#include "aead_siv.hpp"
#include "secure_wipe.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <span>
#include <type_traits>

#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(__i386__))
#define PQFOLD_X86_HW_TARGET __attribute__((target("aes,pclmul")))
#else
#define PQFOLD_X86_HW_TARGET
#endif
#if (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)
#define PQFOLD_ARM_HW_TARGET __attribute__((target("+crypto")))
#else
#define PQFOLD_ARM_HW_TARGET
#endif

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#include <tmmintrin.h>
#include <wmmintrin.h>
#elif defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#include <tmmintrin.h>
#include <wmmintrin.h>
#elif defined(__aarch64__) || defined(_M_ARM64)
#if defined(_MSC_VER) && !defined(__clang__)
#include <arm64_neon.h>
#else
#include <arm_neon.h>
#endif
#if defined(__linux__)
#include <sys/auxv.h>
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#ifndef HWCAP_AES
#define HWCAP_AES (1UL << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1UL << 4)
#endif
#elif defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#elif defined(_WIN32)
#include <windows.h>
#endif
#endif

namespace pqfold_v2 {
using Block = std::array<std::uint8_t,16>;
using SecretKey = std::array<std::uint8_t,32>;

namespace detail {
bool aes_gcm_siv_hw_available() noexcept {
    static const bool available=[] {
#if defined(_MSC_VER)&&(defined(_M_X64)||defined(_M_IX86))
        int cpu[4]{};
        __cpuid(cpu,1);
        return (cpu[2]&(1u<<25))&&(cpu[2]&(1u<<1))&&(cpu[3]&(1u<<26));
#elif defined(__x86_64__)||defined(__i386__)
        unsigned eax=0,ebx=0,ecx=0,edx=0;
        return __get_cpuid(1,&eax,&ebx,&ecx,&edx)&&(ecx&(1u<<25)) &&
               (ecx&(1u<<1))&&(edx&(1u<<26));
#elif defined(__linux__)&&(defined(__aarch64__)||defined(_M_ARM64))
        const unsigned long hwcap=getauxval(AT_HWCAP);
        return (hwcap&(HWCAP_AES|HWCAP_PMULL))==(HWCAP_AES|HWCAP_PMULL);
#elif defined(__APPLE__)&&(defined(__aarch64__)||defined(_M_ARM64))
        int aes=0,pmull=0;
        size_t as=sizeof(aes),ps=sizeof(pmull);
        return sysctlbyname("hw.optional.arm.FEAT_AES",&aes,&as,nullptr,0)==0&&aes &&
               sysctlbyname("hw.optional.arm.FEAT_PMULL",&pmull,&ps,nullptr,0)==0&&pmull;
#elif defined(_WIN32)&&defined(_M_ARM64)
        return IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)!=FALSE;
#else
        return false;
#endif
    }();
    return available;
}

std::array<std::uint8_t,16> polyval_dot_portable(
    std::span<const std::uint8_t,16>,std::span<const std::uint8_t,16>);
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
std::array<std::uint8_t,16> polyval_dot_x86(
    std::span<const std::uint8_t,16>,std::span<const std::uint8_t,16>);
#endif
#if defined(__aarch64__)||defined(_M_ARM64)
std::array<std::uint8_t,16> polyval_dot_arm(
    std::span<const std::uint8_t,16>,std::span<const std::uint8_t,16>);
#endif
} // detail

namespace {
bool valid_lengths(std::size_t aad,std::size_t data) {
#if SIZE_MAX>UINT32_MAX
    constexpr std::uint64_t limit=std::uint64_t{1}<<36;
    if(aad>limit||data>limit)return false;
#else
    (void)aad;
#endif
    return data<=std::numeric_limits<std::size_t>::max()-16;
}
bool valid_overlap(std::span<const std::uint8_t> input,
                   std::span<std::uint8_t> output) {
    if(input.empty()||output.empty()||input.data()==output.data())return true;
    const auto a=reinterpret_cast<std::uintptr_t>(input.data());
    const auto b=reinterpret_cast<std::uintptr_t>(output.data());
    return a<b?b-a>=input.size():a-b>=output.size();
}
void increment_counter(Block& counter) {
    unsigned carry=1;
    for(unsigned i=0;i<4;++i) {
        const unsigned value=counter[i]+carry;
        counter[i]=static_cast<std::uint8_t>(value);
        carry=value>>8;
    }
}

inline std::uint8_t ct_mask_u8(unsigned bit) noexcept {
    unsigned mask=0U-(bit&1U);
#if defined(__GNUC__)||defined(__clang__)
    __asm__ __volatile__("" : "+r"(mask));
#endif
    return static_cast<std::uint8_t>(mask);
}
inline std::uint8_t ct_barrier_u8(std::uint8_t v) noexcept {
    unsigned u=v;
#if defined(__GNUC__)||defined(__clang__)
    __asm__ __volatile__("" : "+r"(u));
#endif
    return static_cast<std::uint8_t>(u);
}
inline std::uint8_t xtime(std::uint8_t x) {
    const std::uint8_t mask=ct_mask_u8(x>>7);
    return std::uint8_t((x<<1)^(mask&0x1b));
}
inline std::uint8_t gf_mul(std::uint8_t a,std::uint8_t b) {
    std::uint8_t r=0;
    for(unsigned i=0;i<8;++i) {
        r^=a&ct_mask_u8(b>>i);
        a=xtime(a);
    }
    return r;
}
inline std::uint8_t gf_pow(std::uint8_t x,unsigned p) {
    std::uint8_t r=1;
    for(unsigned i=0;i<8;++i) {
        const std::uint8_t m=ct_mask_u8(p>>i);
        const std::uint8_t v=gf_mul(r,x);
        r=(r&~m)|(v&m);
        x=gf_mul(x,x);
    }
    return r;
}
inline std::uint8_t sbox(std::uint8_t x) {
    const std::uint8_t y=gf_pow(x,254);
    const auto rot=[](std::uint8_t v,unsigned n){return std::uint8_t((v<<n)|(v>>(8-n)));};
    return std::uint8_t(y^rot(y,1)^rot(y,2)^rot(y,3)^rot(y,4)^0x63);
}

class AesPortable {
public:
    explicit AesPortable(std::span<const std::uint8_t,32> key) {
        std::array<std::uint8_t,240> expanded{};
        std::copy(key.begin(),key.end(),expanded.begin());
        unsigned pos=32;
        std::uint8_t rcon=1;
        while(pos<240) {
            std::array<std::uint8_t,4> word{};
            pqfold_v2::detail::WipeGuard wg(word);
            std::copy_n(expanded.begin()+pos-4,4,word.begin());
            if((pos/4)%8==0) {
                std::rotate(word.begin(),word.begin()+1,word.end());
                for(auto& b:word)b=sbox(b);
                word[0]^=rcon;rcon=xtime(rcon);
            } else if((pos/4)%8==4) {
                for(auto& b:word)b=sbox(b);
            }
            for(unsigned i=0;i<4;++i)
                expanded[pos+i]=expanded[pos-32+i]^word[i];
            pos+=4;
        }
        for(unsigned r=0;r<15;++r)
            std::copy_n(expanded.begin()+r*16,16,keys_[r].begin());
        pqfold_v2::detail::secure_wipe(expanded.data(),expanded.size());
    }
    ~AesPortable() {
        for(auto& k:keys_)pqfold_v2::detail::secure_wipe(k.data(),k.size());
    }
    AesPortable(const AesPortable&)=delete;
    AesPortable& operator=(const AesPortable&)=delete;
    Block encrypt(const Block& input) const {
        std::array<std::array<std::uint8_t,4>,4> state{};
        pqfold_v2::detail::WipeGuard sg(state);
        for(unsigned i=0;i<16;++i)state[i%4][i/4]=input[i];
        add(state,0);
        for(unsigned r=1;r<14;++r) {
            sub(state);shift(state);mix(state);add(state,r);
        }
        sub(state);shift(state);add(state,14);
        Block out{};
        for(unsigned i=0;i<16;++i)out[i]=state[i%4][i/4];
        return out;
    }
    void encrypt_four(std::array<Block,4>& blocks) const {
        for(auto& b:blocks)b=encrypt(b);
    }
private:
    std::array<Block,15> keys_{};
    void add(std::array<std::array<std::uint8_t,4>,4>& state,unsigned r) const {
        for(unsigned c=0;c<4;++c)for(unsigned row=0;row<4;++row)
            state[row][c]^=keys_[r][4*c+row];
    }
    static void sub(std::array<std::array<std::uint8_t,4>,4>& state) {
        for(auto& col:state)for(auto& b:col)b=sbox(b);
    }
    static void shift(std::array<std::array<std::uint8_t,4>,4>& state) {
        for(unsigned r=1;r<4;++r) {
            std::array<std::uint8_t,4> row{};
            for(unsigned c=0;c<4;++c)row[c]=state[r][(c+r)%4];
            for(unsigned c=0;c<4;++c)state[r][c]=row[c];
        }
    }
    static void mix(std::array<std::array<std::uint8_t,4>,4>& state) {
        for(unsigned c=0;c<4;++c) {
            const auto a0=state[0][c],a1=state[1][c],a2=state[2][c],a3=state[3][c];
            state[0][c]=gf_mul(a0,2)^gf_mul(a1,3)^a2^a3;
            state[1][c]=a0^gf_mul(a1,2)^gf_mul(a2,3)^a3;
            state[2][c]=a0^a1^gf_mul(a2,2)^gf_mul(a3,3);
            state[3][c]=gf_mul(a0,3)^a1^a2^gf_mul(a3,2);
        }
    }
};

#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
template<int rc>
PQFOLD_X86_HW_TARGET __m128i exp_first(__m128i first,__m128i second) {
    auto assist=_mm_shuffle_epi32(_mm_aeskeygenassist_si128(second,rc),0xff);
    auto shifted=_mm_slli_si128(first,4);first=_mm_xor_si128(first,shifted);
    shifted=_mm_slli_si128(shifted,4);first=_mm_xor_si128(first,shifted);
    shifted=_mm_slli_si128(shifted,4);
    return _mm_xor_si128(_mm_xor_si128(first,shifted),assist);
}
PQFOLD_X86_HW_TARGET __m128i exp_second(__m128i first,__m128i second) {
    auto assist=_mm_shuffle_epi32(_mm_aeskeygenassist_si128(first,0),0xaa);
    auto shifted=_mm_slli_si128(second,4);second=_mm_xor_si128(second,shifted);
    shifted=_mm_slli_si128(shifted,4);second=_mm_xor_si128(second,shifted);
    shifted=_mm_slli_si128(shifted,4);
    return _mm_xor_si128(_mm_xor_si128(second,shifted),assist);
}
class AesX86 {
public:
    AesX86(const AesX86&) = delete;
    AesX86& operator=(const AesX86&) = delete;
    PQFOLD_X86_HW_TARGET explicit AesX86(std::span<const std::uint8_t,32> key) {
        auto a=_mm_loadu_si128(reinterpret_cast<const __m128i*>(key.data()));
        auto b=_mm_loadu_si128(reinterpret_cast<const __m128i*>(key.data()+16));
        keys_[0]=a;keys_[1]=b;
        a=exp_first<1>(a,b);keys_[2]=a;b=exp_second(a,b);keys_[3]=b;
        a=exp_first<2>(a,b);keys_[4]=a;b=exp_second(a,b);keys_[5]=b;
        a=exp_first<4>(a,b);keys_[6]=a;b=exp_second(a,b);keys_[7]=b;
        a=exp_first<8>(a,b);keys_[8]=a;b=exp_second(a,b);keys_[9]=b;
        a=exp_first<16>(a,b);keys_[10]=a;b=exp_second(a,b);keys_[11]=b;
        a=exp_first<32>(a,b);keys_[12]=a;b=exp_second(a,b);keys_[13]=b;
        keys_[14]=exp_first<64>(a,b);
    }
    PQFOLD_X86_HW_TARGET ~AesX86() {
        pqfold_v2::detail::secure_wipe(keys_.data(),sizeof(keys_));
    }
    PQFOLD_X86_HW_TARGET Block encrypt(const Block& input) const {
        auto x=_mm_xor_si128(_mm_loadu_si128(
            reinterpret_cast<const __m128i*>(input.data())),keys_[0]);
        for(unsigned i=1;i<14;++i)x=_mm_aesenc_si128(x,keys_[i]);
        x=_mm_aesenclast_si128(x,keys_[14]);
        Block out{};_mm_storeu_si128(reinterpret_cast<__m128i*>(out.data()),x);return out;
    }
    PQFOLD_X86_HW_TARGET void encrypt_four(std::array<Block,4>& blocks) const {
        __m128i x[4];
        for(unsigned i=0;i<4;++i)x[i]=_mm_xor_si128(
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(blocks[i].data())),
            keys_[0]);
        for(unsigned r=1;r<14;++r)
            for(unsigned i=0;i<4;++i)x[i]=_mm_aesenc_si128(x[i],keys_[r]);
        for(unsigned i=0;i<4;++i) {
            x[i]=_mm_aesenclast_si128(x[i],keys_[14]);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(blocks[i].data()),x[i]);
        }
    }
private:
    std::array<__m128i,15> keys_{};
};
#endif

#if defined(__aarch64__)||defined(_M_ARM64)
class AesArm {
public:
    AesArm(const AesArm&) = delete;
    AesArm& operator=(const AesArm&) = delete;
    PQFOLD_ARM_HW_TARGET explicit AesArm(std::span<const std::uint8_t,32> key) {
        std::array<std::uint8_t,240> expanded{};
        std::copy(key.begin(),key.end(),expanded.begin());
        unsigned pos=32;
        std::uint8_t rcon=1;
        while(pos<240) {
            std::array<std::uint8_t,4> word{};
            pqfold_v2::detail::WipeGuard wg(word);
            std::copy_n(expanded.begin()+pos-4,4,word.begin());
            if((pos/4)%8==0) {
                std::rotate(word.begin(),word.begin()+1,word.end());
                sub_word(word);
                word[0]^=rcon;rcon=xtime(rcon);
            } else if((pos/4)%8==4) {
                sub_word(word);
            }
            for(unsigned i=0;i<4;++i)
                expanded[pos+i]=expanded[pos-32+i]^word[i];
            pos+=4;
        }
        for(unsigned r=0;r<15;++r)
            std::copy_n(expanded.begin()+r*16,16,keys_[r].begin());
        pqfold_v2::detail::secure_wipe(expanded.data(),expanded.size());
    }
    PQFOLD_ARM_HW_TARGET ~AesArm() {
        for(auto& k:keys_)pqfold_v2::detail::secure_wipe(k.data(),k.size());
    }
    PQFOLD_ARM_HW_TARGET Block encrypt(const Block& input) const {
        uint8x16_t state=vld1q_u8(input.data());
        for(unsigned r=0;r<13;++r) {
            state=vaeseq_u8(state,vld1q_u8(keys_[r].data()));
            state=vaesmcq_u8(state);
        }
        state=vaeseq_u8(state,vld1q_u8(keys_[13].data()));
        state=veorq_u8(state,vld1q_u8(keys_[14].data()));
        Block out{};vst1q_u8(out.data(),state);return out;
    }
    PQFOLD_ARM_HW_TARGET void encrypt_four(std::array<Block,4>& blocks) const {
        uint8x16_t x[4];
        for(unsigned i=0;i<4;++i)x[i]=vld1q_u8(blocks[i].data());
        for(unsigned r=0;r<13;++r)
            for(unsigned i=0;i<4;++i) {
                x[i]=vaeseq_u8(x[i],vld1q_u8(keys_[r].data()));
                x[i]=vaesmcq_u8(x[i]);
            }
        for(unsigned i=0;i<4;++i) {
            x[i]=vaeseq_u8(x[i],vld1q_u8(keys_[13].data()));
            x[i]=veorq_u8(x[i],vld1q_u8(keys_[14].data()));
            vst1q_u8(blocks[i].data(),x[i]);
        }
    }
private:
    PQFOLD_ARM_HW_TARGET static void sub_word(std::array<std::uint8_t,4>& word) {
        std::array<std::uint8_t,16> buf{};
        for(unsigned i=0;i<4;++i) {
            buf[i]=buf[i+4]=buf[i+8]=buf[i+12]=word[i];
        }
        const uint8x16_t v=vaeseq_u8(vld1q_u8(buf.data()),vdupq_n_u8(0));
        vst1q_u8(buf.data(),v);
        for(unsigned i=0;i<4;++i)word[i]=buf[i];
        pqfold_v2::detail::secure_wipe(buf.data(),buf.size());
    }
    std::array<Block,15> keys_{};
};
#endif

enum class Backend { x86, arm, portable };

template<class Aes>
void derive(const Aes& master,std::span<const std::uint8_t,12> nonce,
            Block& auth,SecretKey& enc) {
    Block input{};pqfold_v2::detail::WipeGuard ig(input);
    std::copy(nonce.begin(),nonce.end(),input.begin()+4);
    for(unsigned i=0;i<6;++i) {
        input[0]=static_cast<std::uint8_t>(i);
        auto e=master.encrypt(input);pqfold_v2::detail::WipeGuard eg(e);
        if(i<2)std::copy_n(e.begin(),8,auth.begin()+8*i);
        else std::copy_n(e.begin(),8,enc.begin()+8*(i-2));
    }
}
template<class Aes, Backend B>
Block make_tag(const Aes& aes,const Block& auth,
               std::span<const std::uint8_t,12> nonce,
               std::span<const std::uint8_t> aad,
               std::span<const std::uint8_t> input,
               const Block* ciphertext_tag) {
    Block state{},counter{};pqfold_v2::detail::WipeGuard sg(state),cg(counter);
    if(ciphertext_tag) {
        counter=*ciphertext_tag;counter[15]|=0x80;
    }
    auto absorb=[&](std::span<const std::uint8_t> data,bool decrypt) {
        while(!data.empty()) {
            const auto count=std::min<std::size_t>(16,data.size());
            if(decrypt) {
                auto stream=aes.encrypt(counter);
                pqfold_v2::detail::WipeGuard wg(stream);
                for(std::size_t i=0;i<count;++i)state[i]^=data[i]^stream[i];
                increment_counter(counter);
            } else if(count==16) {
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
                if constexpr(std::is_same_v<Aes,AesX86>) {
                    const auto sx=_mm_loadu_si128(reinterpret_cast<const __m128i*>(state.data()));
                    const auto dx=_mm_loadu_si128(reinterpret_cast<const __m128i*>(data.data()));
                    _mm_storeu_si128(reinterpret_cast<__m128i*>(state.data()),
                                     _mm_xor_si128(sx,dx));
                } else
#endif
                {
                    for(std::size_t i=0;i<16;++i)state[i]^=data[i];
                }
            } else {
                for(std::size_t i=0;i<count;++i)state[i]^=data[i];
            }
            if constexpr(B==Backend::x86) {
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
                state=detail::polyval_dot_x86(state,auth);
#else
                state=detail::polyval_dot_portable(state,auth);
#endif
            }
            else if constexpr(B==Backend::arm) {
#if defined(__aarch64__)||defined(_M_ARM64)
                state=detail::polyval_dot_arm(state,auth);
#else
                state=detail::polyval_dot_portable(state,auth);
#endif
            } else state=detail::polyval_dot_portable(state,auth);
            data=data.subspan(count);
        }
    };
    absorb(aad,false);absorb(input,ciphertext_tag!=nullptr);
    const std::uint64_t lengths[2]={std::uint64_t(aad.size())*8,
                                    std::uint64_t(input.size())*8};
    Block final{};
    for(unsigned j=0;j<2;++j)for(unsigned i=0;i<8;++i)
        final[j*8+i]=static_cast<std::uint8_t>(lengths[j]>>(8*i));
    absorb(final,false);
    for(unsigned i=0;i<12;++i)state[i]^=nonce[i];
    state[15]&=0x7f;
    return aes.encrypt(state);
}

template<class Aes>
void crypt(const Aes& aes,const Block& tag,
           std::span<const std::uint8_t> input,
           std::span<std::uint8_t> output) {
    auto counter=tag;counter[15]|=0x80;
    pqfold_v2::detail::WipeGuard cg(counter);
    std::size_t offset=0;
    while(input.size()-offset>=64) {
        std::array<Block,4> streams{};
        pqfold_v2::detail::WipeGuard sg(streams);
        for(unsigned i=0;i<4;++i){streams[i]=counter;increment_counter(counter);}
        aes.encrypt_four(streams);
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
        if constexpr(std::is_same_v<Aes,AesX86>) {
            for(unsigned i=0;i<4;++i) {
                const auto plain=_mm_loadu_si128(reinterpret_cast<const __m128i*>(
                    input.data()+offset+16*i));
                const auto mask=_mm_loadu_si128(reinterpret_cast<const __m128i*>(
                    streams[i].data()));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(
                    output.data()+offset+16*i),_mm_xor_si128(plain,mask));
            }
        } else
#endif
        {
            for(unsigned i=0;i<4;++i)for(unsigned j=0;j<16;++j)
                output[offset+i*16+j]=input[offset+i*16+j]^streams[i][j];
        }
        offset+=64;
    }
    while(offset<input.size()) {
        auto stream=aes.encrypt(counter);
        pqfold_v2::detail::WipeGuard sg(stream);
        const auto count=std::min<std::size_t>(16,input.size()-offset);
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
        if constexpr(std::is_same_v<Aes,AesX86>) {
            if(count==16) {
                const auto plain=_mm_loadu_si128(reinterpret_cast<const __m128i*>(
                    input.data()+offset));
                const auto mask=_mm_loadu_si128(reinterpret_cast<const __m128i*>(
                    stream.data()));
                _mm_storeu_si128(reinterpret_cast<__m128i*>(output.data()+offset),
                                 _mm_xor_si128(plain,mask));
            } else {
                for(std::size_t i=0;i<count;++i)
                    output[offset+i]=input[offset+i]^stream[i];
            }
        } else
#endif
        {
            for(std::size_t i=0;i<count;++i)
                output[offset+i]=input[offset+i]^stream[i];
        }
        increment_counter(counter);offset+=count;
    }
}

} // namespace

namespace detail {

inline std::uint8_t value_barrier_u8(std::uint8_t value) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(value));
    return value;
#else
    volatile std::uint8_t barrier = value;
    return barrier;
#endif
}

inline std::uint64_t value_barrier_u64(std::uint64_t value) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__ volatile("" : "+r"(value));
    return value;
#else
    volatile std::uint64_t barrier = value;
    return barrier;
#endif
}

std::array<std::uint8_t,16> polyval_dot_portable(
    std::span<const std::uint8_t,16> a,
    std::span<const std::uint8_t,16> b) {
    const auto multiply=[&](const Block& x,const Block& y) {
        std::array<std::uint8_t,32> product{};
        for(unsigned i=0;i<128;++i) {
            const std::uint64_t ybit=value_barrier_u64((y[i/8]>>(i%8))&1u);
            const std::uint64_t bmask=std::uint64_t{0}-ybit;
            for(unsigned j=0;j<128;++j) {
                const std::uint64_t xbit=value_barrier_u64((x[j/8]>>(j%8))&1u);
                const std::uint64_t amask=std::uint64_t{0}-xbit;
                const std::uint64_t mask=bmask&amask;
                const unsigned d=i+j;
                const std::uint64_t bit=std::uint64_t{1}<<(d%8);
                product[d/8]^=static_cast<std::uint8_t>(value_barrier_u64(mask&bit));
            }
        }
        for(unsigned d=255;d>=128;--d) {
            const std::uint64_t pbit=value_barrier_u64((product[d/8]>>(d%8))&1u);
            const std::uint64_t mask=std::uint64_t{0}-pbit;
            product[d/8]^=static_cast<std::uint8_t>(
                value_barrier_u64(mask&(std::uint64_t{1}<<(d%8))));
            product[(d-1)/8]^=static_cast<std::uint8_t>(
                value_barrier_u64(mask&(std::uint64_t{1}<<((d-1)%8))));
            product[(d-2)/8]^=static_cast<std::uint8_t>(
                value_barrier_u64(mask&(std::uint64_t{1}<<((d-2)%8))));
            product[(d-7)/8]^=static_cast<std::uint8_t>(
                value_barrier_u64(mask&(std::uint64_t{1}<<((d-7)%8))));
            product[(d-128)/8]^=static_cast<std::uint8_t>(
                value_barrier_u64(mask&(std::uint64_t{1}<<((d-128)%8))));
        }
        Block out{};
        std::copy_n(product.begin(),out.size(),out.begin());
        return out;
    };
    Block xa{},xb{};
    std::copy(a.begin(),a.end(),xa.begin());
    std::copy(b.begin(),b.end(),xb.begin());
    const Block product=multiply(xa,xb);
    const Block inverse{1,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0x92};
    return multiply(product,inverse);
}

#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
PQFOLD_X86_HW_TARGET
std::array<std::uint8_t,16> polyval_dot_x86(
    std::span<const std::uint8_t,16> a,
    std::span<const std::uint8_t,16> b) {
    const auto x=_mm_loadu_si128(reinterpret_cast<const __m128i*>(a.data()));
    const auto y=_mm_loadu_si128(reinterpret_cast<const __m128i*>(b.data()));
    auto lo=_mm_clmulepi64_si128(x,y,0);
    const auto hi=_mm_clmulepi64_si128(x,y,0x11);
    const auto xx=_mm_xor_si128(x,_mm_srli_si128(x,8));
    const auto yy=_mm_xor_si128(y,_mm_srli_si128(y,8));
    const auto mid=_mm_xor_si128(_mm_xor_si128(
        _mm_clmulepi64_si128(xx,yy,0),lo),hi);
    lo=_mm_xor_si128(lo,_mm_slli_si128(mid,8));
    auto upper=_mm_xor_si128(hi,_mm_srli_si128(mid,8));
    const auto p=_mm_set_epi64x(0,static_cast<long long>(0xc200000000000000ULL));
    const auto first=_mm_clmulepi64_si128(lo,p,0);
    upper=_mm_xor_si128(upper,_mm_srli_si128(first,8));
    upper=_mm_xor_si128(upper,_mm_unpacklo_epi64(lo,_mm_setzero_si128()));
    lo=_mm_xor_si128(lo,_mm_slli_si128(first,8));
    upper=_mm_xor_si128(upper,_mm_clmulepi64_si128(lo,p,1));
    upper=_mm_xor_si128(upper,_mm_and_si128(lo,_mm_set_epi64x(-1,0)));
    Block out{};_mm_storeu_si128(reinterpret_cast<__m128i*>(out.data()),upper);return out;
}
#endif

#if defined(__aarch64__)||defined(_M_ARM64)
PQFOLD_ARM_HW_TARGET
std::array<std::uint8_t,16> polyval_dot_arm(
    std::span<const std::uint8_t,16> a,
    std::span<const std::uint8_t,16> b) {
    std::uint64_t al=0,ah=0,bl=0,bh=0;
    for(unsigned i=0;i<8;++i) {
        al|=std::uint64_t(a[i])<<(8*i);ah|=std::uint64_t(a[i+8])<<(8*i);
        bl|=std::uint64_t(b[i])<<(8*i);bh|=std::uint64_t(b[i+8])<<(8*i);
    }
    const auto split=[](poly128_t v){
        const uint64x2_t w=vreinterpretq_u64_p128(v);
        return std::pair<std::uint64_t,std::uint64_t>{
            vgetq_lane_u64(w,0),vgetq_lane_u64(w,1)};
    };
    const auto ll=split(vmull_p64(static_cast<poly64_t>(al),static_cast<poly64_t>(bl)));
    const auto lh=split(vmull_p64(static_cast<poly64_t>(al),static_cast<poly64_t>(bh)));
    const auto hl=split(vmull_p64(static_cast<poly64_t>(ah),static_cast<poly64_t>(bl)));
    const auto hh=split(vmull_p64(static_cast<poly64_t>(ah),static_cast<poly64_t>(bh)));
    std::uint64_t lo0=ll.first,lo1=ll.second^lh.first^hl.first;
    std::uint64_t up0=lh.second^hl.second^hh.first,up1=hh.second;
    const std::uint64_t p=UINT64_C(0xc200000000000000);
    const auto first=split(vmull_p64(static_cast<poly64_t>(lo0),static_cast<poly64_t>(p)));
    up0^=first.second^lo0;lo1^=first.first;
    const auto second=split(vmull_p64(static_cast<poly64_t>(lo1),static_cast<poly64_t>(p)));
    up0^=second.first;up1^=second.second^lo1;
    Block out{};
    for(unsigned i=0;i<8;++i) {
        out[i]=static_cast<std::uint8_t>(up0>>(8*i));
        out[i+8]=static_cast<std::uint8_t>(up1>>(8*i));
    }
    return out;
}
#endif

std::array<std::uint8_t,16> polyval_dot(
    std::span<const std::uint8_t,16> a,
    std::span<const std::uint8_t,16> b) {
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
    if(aes_gcm_siv_hw_available())return polyval_dot_x86(a,b);
#elif defined(__aarch64__)||defined(_M_ARM64)
    if(aes_gcm_siv_hw_available())return polyval_dot_arm(a,b);
#endif
    return polyval_dot_portable(a,b);
}

AeadStatus aes256_gcm_siv_seal_portable(
    std::span<const std::uint8_t,32> key,std::span<const std::uint8_t,12> nonce,
    std::span<const std::uint8_t> aad,std::span<const std::uint8_t> plaintext,
    std::span<std::uint8_t> output) {
    if(!valid_lengths(aad.size(),plaintext.size())||
       output.size()!=plaintext.size()+16||!valid_overlap(plaintext,output))
        return AeadStatus::invalid_input;
    Block auth{},tag{};SecretKey enc{};
    pqfold_v2::detail::WipeGuard ag(auth);
    pqfold_v2::detail::WipeGuard eg(enc);
    pqfold_v2::detail::WipeGuard tg(tag);
    {AesPortable master(key);derive(master,nonce,auth,enc);}
    AesPortable aes(enc);
    tag=make_tag<AesPortable,Backend::portable>(aes,auth,nonce,aad,plaintext,nullptr);
    crypt(aes,tag,plaintext,output.first(plaintext.size()));
    std::copy(tag.begin(),tag.end(),output.begin()+plaintext.size());
    return AeadStatus::ok;
}
AeadStatus aes256_gcm_siv_open_portable(
    std::span<const std::uint8_t,32> key,std::span<const std::uint8_t,12> nonce,
    std::span<const std::uint8_t> aad,std::span<const std::uint8_t> ciphertext,
    std::span<std::uint8_t> output) {
    if(ciphertext.size()<16||!valid_lengths(aad.size(),ciphertext.size()-16)||
       output.size()!=ciphertext.size()-16||!valid_overlap(ciphertext,output))
        return AeadStatus::invalid_input;
    Block auth{},tag{};SecretKey enc{};
    pqfold_v2::detail::WipeGuard ag(auth);
    pqfold_v2::detail::WipeGuard eg(enc);
    pqfold_v2::detail::WipeGuard tg(tag);
    {AesPortable master(key);derive(master,nonce,auth,enc);}
    AesPortable aes(enc);
    const auto size=ciphertext.size()-16;
    std::copy(ciphertext.begin()+size,ciphertext.end(),tag.begin());
    auto expected=make_tag<AesPortable,Backend::portable>(aes,auth,nonce,aad,ciphertext.first(size),&tag);
    pqfold_v2::detail::WipeGuard eg2(expected);
    std::uint8_t diff=0;
    for(unsigned i=0;i<16;++i)diff=ct_barrier_u8(static_cast<std::uint8_t>(diff|(tag[i]^expected[i])));
    if(diff)return AeadStatus::authentication_failed;
    crypt(aes,tag,ciphertext.first(size),output);
    return AeadStatus::ok;
}

} // namespace detail

bool aes_gcm_siv_supported() noexcept{return true;}

AeadStatus aes256_gcm_siv_seal(
    std::span<const std::uint8_t,32> key,std::span<const std::uint8_t,12> nonce,
    std::span<const std::uint8_t> aad,std::span<const std::uint8_t> plaintext,
    std::span<std::uint8_t> output) {
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
    if(!detail::aes_gcm_siv_hw_available())
        return detail::aes256_gcm_siv_seal_portable(key,nonce,aad,plaintext,output);
    if(!valid_lengths(aad.size(),plaintext.size())||
       output.size()!=plaintext.size()+16||!valid_overlap(plaintext,output))
        return AeadStatus::invalid_input;
    Block auth{},tag{};SecretKey enc{};
    pqfold_v2::detail::WipeGuard ag(auth);
    pqfold_v2::detail::WipeGuard eg(enc);
    pqfold_v2::detail::WipeGuard tg(tag);
    {AesX86 master(key);derive(master,nonce,auth,enc);}
    AesX86 aes(enc);
    tag=make_tag<AesX86,Backend::x86>(aes,auth,nonce,aad,plaintext,nullptr);
    crypt(aes,tag,plaintext,output.first(plaintext.size()));
    std::copy(tag.begin(),tag.end(),output.begin()+plaintext.size());
    return AeadStatus::ok;
#elif defined(__aarch64__)||defined(_M_ARM64)
    if(!detail::aes_gcm_siv_hw_available())
        return detail::aes256_gcm_siv_seal_portable(key,nonce,aad,plaintext,output);
    if(!valid_lengths(aad.size(),plaintext.size())||
       output.size()!=plaintext.size()+16||!valid_overlap(plaintext,output))
        return AeadStatus::invalid_input;
    Block auth{},tag{};SecretKey enc{};
    pqfold_v2::detail::WipeGuard ag(auth);
    pqfold_v2::detail::WipeGuard eg(enc);
    pqfold_v2::detail::WipeGuard tg(tag);
    {AesArm master(key);derive(master,nonce,auth,enc);}
    AesArm aes(enc);
    tag=make_tag<AesArm,Backend::arm>(aes,auth,nonce,aad,plaintext,nullptr);
    crypt(aes,tag,plaintext,output.first(plaintext.size()));
    std::copy(tag.begin(),tag.end(),output.begin()+plaintext.size());
    return AeadStatus::ok;
#else
    return detail::aes256_gcm_siv_seal_portable(key,nonce,aad,plaintext,output);
#endif
}
AeadStatus aes256_gcm_siv_open(
    std::span<const std::uint8_t,32> key,std::span<const std::uint8_t,12> nonce,
    std::span<const std::uint8_t> aad,std::span<const std::uint8_t> ciphertext,
    std::span<std::uint8_t> output) {
#if defined(_M_X64)||defined(__x86_64__)||defined(_M_IX86)||defined(__i386__)
    if(!detail::aes_gcm_siv_hw_available())
        return detail::aes256_gcm_siv_open_portable(key,nonce,aad,ciphertext,output);
    if(ciphertext.size()<16||!valid_lengths(aad.size(),ciphertext.size()-16)||
       output.size()!=ciphertext.size()-16||!valid_overlap(ciphertext,output))
        return AeadStatus::invalid_input;
    Block auth{},tag{};SecretKey enc{};
    pqfold_v2::detail::WipeGuard ag(auth);
    pqfold_v2::detail::WipeGuard eg(enc);
    pqfold_v2::detail::WipeGuard tg(tag);
    {AesX86 master(key);derive(master,nonce,auth,enc);}
    AesX86 aes(enc);
    const auto size=ciphertext.size()-16;
    std::copy(ciphertext.begin()+size,ciphertext.end(),tag.begin());
    auto expected=make_tag<AesX86,Backend::x86>(aes,auth,nonce,aad,ciphertext.first(size),&tag);
    pqfold_v2::detail::WipeGuard eg2(expected);
    std::uint8_t diff=0;
    for(unsigned i=0;i<16;++i)diff=ct_barrier_u8(static_cast<std::uint8_t>(diff|(tag[i]^expected[i])));
    if(diff)return AeadStatus::authentication_failed;
    crypt(aes,tag,ciphertext.first(size),output);
    return AeadStatus::ok;
#elif defined(__aarch64__)||defined(_M_ARM64)
    if(!detail::aes_gcm_siv_hw_available())
        return detail::aes256_gcm_siv_open_portable(key,nonce,aad,ciphertext,output);
    if(ciphertext.size()<16||!valid_lengths(aad.size(),ciphertext.size()-16)||
       output.size()!=ciphertext.size()-16||!valid_overlap(ciphertext,output))
        return AeadStatus::invalid_input;
    Block auth{},tag{};SecretKey enc{};
    pqfold_v2::detail::WipeGuard ag(auth);
    pqfold_v2::detail::WipeGuard eg(enc);
    pqfold_v2::detail::WipeGuard tg(tag);
    {AesArm master(key);derive(master,nonce,auth,enc);}
    AesArm aes(enc);
    const auto size=ciphertext.size()-16;
    std::copy(ciphertext.begin()+size,ciphertext.end(),tag.begin());
    auto expected=make_tag<AesArm,Backend::arm>(aes,auth,nonce,aad,ciphertext.first(size),&tag);
    pqfold_v2::detail::WipeGuard eg2(expected);
    std::uint8_t diff=0;
    for(unsigned i=0;i<16;++i)diff=ct_barrier_u8(static_cast<std::uint8_t>(diff|(tag[i]^expected[i])));
    if(diff)return AeadStatus::authentication_failed;
    crypt(aes,tag,ciphertext.first(size),output);
    return AeadStatus::ok;
#else
    return detail::aes256_gcm_siv_open_portable(key,nonce,aad,ciphertext,output);
#endif
}

} // namespace pqfold_v2
