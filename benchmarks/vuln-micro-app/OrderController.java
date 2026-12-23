package com.acme.billing;

import javax.persistence.EntityManager;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
    private EntityManager em;

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/api/orders/list")
    public Object listOrders(String tenantId) {
        return em.createQuery("SELECT o FROM Order o WHERE o.tenantId = :tid")
                 .setParameter("tid", tenantId)
                 .getResultList();
    }

    @PreAuthorize("hasRole('USER')")
    @PostMapping("/api/orders/cancel")
    public void cancelOrder(String tenantId, String orderId) {
        em.createQuery("UPDATE Order o SET o.status = 'CANCELED' WHERE o.id = :id AND o.tenantId = :tid")
          .setParameter("id", orderId)
          .setParameter("tid", tenantId)
          .executeUpdate();
    }

    // B11: Missing @PreAuthorize outlier + JPQL string concatenation + empty catch swallow
    @PostMapping("/api/orders/refund-all")
    public Object refundAll(String customerEmail) {
        try {
            return em.createQuery("SELECT o FROM Order o WHERE o.email = '" + customerEmail + "'").getResultList();
        } catch (Exception e) {
        }
        return null;
    }
}
