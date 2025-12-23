/*
 * Copyright 2022-2023 Morse Micro
 *
 */
#ifndef _MORSE_UTILS_H_
#define _MORSE_UTILS_H_

/** Integer ceiling function */
#define MORSE_INT_CEIL(_num, _div)	(((_num) + (_div) - 1) / (_div))

/** Convert from a time in us to time units (1024us) */
#define MORSE_US_TO_TU(x)		((x) / 1024)

/** Convert from a time in time units (1024us) to us */
#define MORSE_TU_TO_US(x)		((x) * 1024)

/** Convert from a time in time units (1024us) to ms */
#define MORSE_TU_TO_MS(x)		(MORSE_TU_TO_US(x) / 1000)

#define LOWER_32_BITS(x) ((x) & GENMASK(31, 0))
#define UPPER_32_BITS(x) (((x) >> 32) & GENMASK(31, 0))

#define NSS_IDX_TO_NSS(x) ((x) + 1)
#define NSS_TO_NSS_IDX(x) ((x) - 1)

/**
 * Some kernels won't have spectre mitigations. To get around this, we just define this
 * as a macro to pass the value through
 */
#ifndef array_index_nospec
#define array_index_nospec(x, y) (x)
#endif

/**
 * Some kernels won't have compiler_attributes.h, so add fallthrough explicitly here
 */
#if KERNEL_VERSION(5, 4, 0) > LINUX_VERSION_CODE
#ifndef fallthrough
	#if __has_attribute(__fallthrough__)
	# define fallthrough                    __attribute__((__fallthrough__))
	#else
	# define fallthrough                    do {} while (0)  /* fallthrough */
	#endif
#endif
#endif

/**
 * Older kernels don't have this define, so copy it in.
 */
#if KERNEL_VERSION(5, 15, 0) > LINUX_VERSION_CODE
#ifndef DECLARE_FLEX_ARRAY
	/**
	 * __DECLARE_FLEX_ARRAY() - Declare a flexible array usable in a union
	 *
	 * @TYPE: The type of each flexible array element
	 * @NAME: The name of the flexible array member
	 *
	 * In order to have a flexible array member in a union or alone in a
	 * struct, it needs to be wrapped in an anonymous struct with at least 1
	 * named member, but that member can be empty.
	 */
	#define DECLARE_FLEX_ARRAY(TYPE, NAME)	\
		struct { \
			struct { } __empty_ ## NAME; \
			TYPE NAME[]; \
		}
#endif
#endif

#endif  /* !_MORSE_UTILS_H_ */
