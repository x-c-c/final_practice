#include "prng.h"
constexpr size_t LFSR1_BITS = 39;	// разрядность первого регистра
constexpr size_t LFSR2_BITS = 127;	// разрядность второго регистра
constexpr size_t TOTAL_BITS = LFSR1_BITS + LFSR2_BITS;	//39 + 127 = 166

constexpr size_t BITS_PER_BYTE	= 8;
constexpr size_t REQUIRED_BYTES	= (TOTAL_BITS + BITS_PER_BYTE - 1) / BITS_PER_BYTE;	// Округление TOTAL_BITS до целых байт вверх (21 байт)

constexpr size_t WORD_SIZE	= sizeof(uint64_t);								// 8 байт
constexpr size_t WORD_NUM	= (REQUIRED_BYTES + WORD_SIZE - 1) / WORD_SIZE;	// 3 слова

// Маски для усечения
constexpr uint64_t MASK_LFSR1 = (1ULL << LFSR1_BITS) - 1;	// 0x7F FFFF FFFF

// Для второго регистра (127 бит) нельзя использовать один uint64_t
// Храним отдельно маску для старшей 63-битной части
constexpr uint64_t MASK_LFSR2_HIGH = (1ULL << (LFSR2_BITS - 64)) - 1;	// 0x7FFF FFFF FFFF FFFF

// Размеры частей, извлекаемых из трёх 64‑битных слов для второго регистра
constexpr int LOW_PART_BITS		= 64 - (LFSR1_BITS % 64);						// 25
constexpr int MID_PART_BITS		= 64;											// 64
constexpr int HIGH_PART_BITS	= LFSR2_BITS - MID_PART_BITS - LOW_PART_BITS;	// 38
																				// Проверка: 25 + 64 + 38 = 127

static uint64_t rlz1;		// LFSR1_BITS бит
static uint64_t rlz2_low;	// младшие 64 бита
static uint64_t rlz2_high;	// старшие 63 бита (биты 64...126)

void init_prng(const uint8_t* key)
{
	// Читаем NUM_WORDS слов из ключа
	uint64_t word[WORD_NUM];
	for (size_t i = 0; i < WORD_NUM; ++i)
	{
		std::memcpy(&word[i], key + i * WORD_SIZE, WORD_SIZE);
	}
	
	// Первый регистр (39 бит)
	rlz1 = word[0] & MASK_LFSR1;
	
	// Второй регистр (127 бит)
	uint64_t low_part	= (word[0] >> LFSR1_BITS) & ((1ULL << LOW_PART_BITS) - 1);	// low_part  : старшие LOW_PART_BITS бит из w[0] (после rlz1)
	uint64_t mid_part	=  word[1];													// mid_part  : всё w[1] (64 бита)
	uint64_t high_part	=  word[2] & ((1ULL << HIGH_PART_BITS) - 1);				// high_part : младшие HIGH_PART_BITS бит из w[2]

	// Раскладываем по двум 64‑битным переменным:
	rlz2_low  = (mid_part << LOW_PART_BITS) | low_part;
	rlz2_high = ((high_part << LOW_PART_BITS) | (mid_part >> (64 - LOW_PART_BITS))) & MASK_LFSR2_HIGH;
}


// Доступ к отдельным битам 127‑битного регистра
static bool get_bit_rlz2(int pos)
{
	if (pos < 64)
	{
		return (rlz2_low >> pos) & 1; // биты 0...63
	}
	else
	{
		return (rlz2_high >> (pos - 64)) & 1; // биты 64...127
	}
}

// Сдвиг 127‑битного регистра вправо, новый бит в позицию 126
static void shift_rlz2(bool new_bit)
{
	// Перенос из младшего бита r2_high в старший бит r2_low
	bool carry = rlz2_high & 1;
	rlz2_low >>= 1;
	if (carry)
	{
		rlz2_low |= (1ULL << 63);
	}
	rlz2_high >>= 1;
	// Вставка нового бита в позицию 126 (бит 62 внутри rlz2_high)
	if (new_bit)
	{
		rlz2_high |= (1ULL << 62);
	}	
	else
	{
		rlz2_high &= ~(1ULL << 62);
	}
}

uint64_t prng(int bits)
{
	uint64_t result = 0;
	for (int i = 0; i < bits; ++i)
	{
		// Первый регистр (полином x^39 + x^4 + 1)
		bool bit1 = ((rlz1 >> 38) & 1) ^ ((rlz1 >> 3) & 1);
		rlz1 = ((rlz1 << 1) | bit1) & MASK_LFSR1;
		
		// Второй регистр (полином x^127 + x^7 + 1)
		bool bit_pos_126 = get_bit_rlz2(126);
		bool bit_pos_6 = get_bit_rlz2(6);
		bool bit2 = bit_pos_126 ^ bit_pos_6;
		shift_rlz2(bit2);

		result = (result << 1) | (bit1 ^ bit2);
	}
	return result;
}

void wipe_memory(volatile void* ptr, size_t size)
{
	volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
	for (size_t i = 0; i < size; i += 8)
	{
		uint64_t r = prng(64); // генерируем 64 бита случайных данных
		size_t remaining = size - i;
		for (size_t j = 0; j < 8 && j < remaining; ++j)
		{
			p[i + j] = static_cast<uint8_t>((r >> (8 * j)) & 0xFF);
		}
	}
}
